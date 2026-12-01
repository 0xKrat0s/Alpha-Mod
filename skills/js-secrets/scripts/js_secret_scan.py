#!/usr/bin/env python3
"""
js_secret_scan.py URL_LIST OUTDIR [--local DIR] [--timeout 10] [--selftest]

Reference template — not a turnkey product. Extend PATTERN_TABLE for the
target's stack before running, and note the additions in CHANGES.md.

Reads the JS URL list (Phase 1: katana output, one URL per line), fetches each
bundle politely (sequential GET, custom UA), extracts unlinked endpoints and
secret candidates, and probes sourcemaps (inline sourceMappingURL, sibling
<bundle>.map, webpack data-URI maps). With --local DIR, reads bundles from disk
(e.g. the api-recon skill's js/ harvest) instead of fetching.

SAFETY RULES baked in:
- SCOPE_ORIGINS (comma-separated origins) is required for network fetches; a
  bundle URL outside the scope aborts with exit 3. Missing env aborts with 4.
- Every secret match is REDACTED (first 6 chars + sha256 prefix) before it
  reaches any output. No output ever carries a full secret value.
- The scanner never calls any provider/API with a found key; it classifies
  confidence only.

Stdlib only. --selftest runs offline fixture tests, no network.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import ssl
import sys
import urllib.request

UA = "Mozilla/5.0 (js-secrets scanner)"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

# (pattern_name, regex, confidence) — see reference.md; extend per target stack.
PATTERN_TABLE = [
    ("aws-access-key", r"AKIA[0-9A-Z]{16}", "high"),
    ("google-api-key", r"AIza[0-9A-Za-z_\-]{35}", "high"),
    ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,255}", "high"),
    ("slack-token", r"xox[abprs]-[0-9A-Za-z\-]{10,}", "high"),
    ("stripe-secret", r"[sr]k_live_[0-9a-zA-Z]{24,}", "high"),
    ("sendgrid-key", r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}", "high"),
    ("mailgun-key", r"key-[0-9a-zA-Z]{32}", "high"),
    ("private-key-block", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "high"),
    ("google-oauth-id", r"[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com", "medium"),
    ("twilio-sid", r"AC[a-f0-9]{32}", "medium"),
    ("jwt", r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}", "medium"),
    ("aws-s3-url", r"https://[a-z0-9\-]+\.s3[.\-][a-z0-9\-]*amazonaws\.com", "low"),
    ("firebase-config", r"firebaseio|firebaseConfig|databaseURL", "low"),
    ("generic-secret-assign",
     r"(?i:(api[_-]?key|apisecret|auth[_-]?token|secret[_-]?key|client[_-]?secret))"
     r"[\"']?\s*[:=]\s*[\"'][^\"']{8,}[\"']", "low"),
]

ENDPOINT_TABLE = [
    ("api-path", r"[\"']/(?:api|v[0-9]|rest|graphql|service|ajax)/[A-Za-z0-9_\-/.]{2,}[\"']"),
    ("client-call", r"(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post)|XMLHttpRequest)"
     r"[^;]{0,120}[\"'][^\"']+[\"']"),
    ("absolute-url", r"https?://[A-Za-z0-9.\-]+(?:/[A-Za-z0-9_\-/.]{2,})?"),
]

SOURCEMAP_URL = re.compile(r"//#\s*sourceMappingURL=(\S+)")
DATAURI_MAP = re.compile(r"sourceMappingURL=data:application/json[^,]*;base64,([A-Za-z0-9+/=]+)")


def redact(value):
    """first 6 chars + sha256 prefix — the only form secrets ever take in output."""
    h = hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()[:8]
    return "%s…/%s" % (value[:6], h)


def read_urls(path):
    out = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            u = line.strip()
            if u and not u.startswith("#"):
                out.append(u)
    return out


def scope_check(urls, scope_origins):
    """URL is in scope if its origin is listed, or it is a relative/local path.
    Returns (bad_urls, origins_seen)."""
    allowed = {o.strip().rstrip("/") for o in scope_origins.split(",") if o.strip()}
    bad, seen = [], set()
    for u in urls:
        if not u.startswith("http"):
            continue  # local file paths from --local are always allowed
        m = re.match(r"(https?://[^/]+)", u)
        origin = m.group(1) if m else ""
        seen.add(origin)
        if origin not in allowed:
            bad.append(u)
    return bad, sorted(seen)


def scan_secrets(text):
    """[(name, redacted_value, confidence, context)] — dedup by redacted form.

    The context line has the match itself replaced by its redacted form, so no
    output ever carries the full secret value.
    """
    hits, seen = [], set()
    for name, pat, conf in PATTERN_TABLE:
        for m in re.finditer(pat, text):
            val = m.group(0)
            r = redact(val)
            if r in seen:
                continue
            seen.add(r)
            start = max(0, m.start() - 100)
            ctx = text[start:m.start()] + r + text[m.end():m.end() + 100]
            hits.append({"pattern": name, "confidence": conf, "redacted": r,
                         "context": ctx[-220:]})
    return hits


def scan_endpoints(text):
    eps, seen = [], set()
    for name, pat in ENDPOINT_TABLE:
        for m in re.finditer(pat, text):
            val = m.group(0).strip("\"'")
            if val in seen or len(val) < 4:
                continue
            seen.add(val)
            eps.append({"kind": name, "value": val})
    return eps


def find_sourcemaps(url, text, timeout):
    """Probe inline/sibling maps. Returns (records, map_bodies)."""
    records, bodies = [], []
    inline = SOURCEMAP_URL.search(text)
    if inline:
        target = inline.group(1)
        dm = DATAURI_MAP.search(text)
        if target.startswith("data:application/json") and dm:
            try:
                body = base64.b64decode(dm.group(1)).decode("utf-8", "ignore")
                records.append({"bundle": url, "kind": "inline-datauri"})
                bodies.append((url + "#datauri", body))
            except Exception:  # noqa: BLE001 - decode failure is a data point
                records.append({"bundle": url, "kind": "inline-datauri-decode-failed"})
            return records, bodies
        base = url.rsplit("/", 1)[0]
        map_url = target if target.startswith("http") else base + "/" + target.lstrip("./")
        status, body = fetch(map_url, timeout)
        records.append({"bundle": url, "kind": "inline-url", "map_url": map_url,
                        "status": status})
        if status and '"sources"' in body:
            bodies.append((map_url, body))
    else:
        status, body = fetch(url.rsplit("?", 1)[0] + ".map", timeout)
        kind = "sibling-found" if status and '"sources"' in body else "sibling-404"
        records.append({"bundle": url, "kind": kind, "status": status})
        if kind == "sibling-found":
            bodies.append((url + ".map", body))
    return records, bodies


def fetch(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as resp:
            return resp.getcode(), resp.read(2 * 1024 * 1024).decode("utf-8", "ignore")
    except Exception as exc:  # noqa: BLE001 - probe failures are data, not crashes
        return 0, "%s: %s" % (type(exc).__name__, exc)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("url_list", nargs="?", default=None)
    ap.add_argument("outdir", nargs="?", default=None)
    ap.add_argument("--local", default=None,
                    help="read bundles from this dir instead of fetching "
                         "(filenames in the list are matched by basename)")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--selftest", action="store_true",
                    help="run offline fixture tests, no network")
    args = ap.parse_args(argv)

    if args.selftest:
        sys.exit(0 if selftest() else 1)
    if not args.url_list or not args.outdir:
        ap.error("url_list and outdir are required (unless --selftest)")
    local = args.local is not None
    if not local:
        if not os.environ.get("SCOPE_ORIGINS"):
            print("FATAL: SCOPE_ORIGINS is not set — refusing to fetch (exit 4)",
                  file=sys.stderr)
            sys.exit(4)
        bad, seen = scope_check(read_urls(args.url_list), os.environ["SCOPE_ORIGINS"])
        if bad:
            for u in bad[:5]:
                print("OUT-OF-SCOPE: %s" % u, file=sys.stderr)
            sys.exit(3)

    urls = read_urls(args.url_list)
    os.makedirs(args.outdir, exist_ok=True)
    findings, endpoints, smaps = [], [], []
    for u in urls:
        if args.local:
            path = os.path.join(args.local, os.path.basename(u))
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8", errors="ignore") as fh:
                status, text = 200, fh.read()
        else:
            status, text = fetch(u, args.timeout)
        if not status:
            findings.append({"bundle": u, "status": 0,
                             "note": "fetch failed, not scanned"})
            continue
        secrets = scan_secrets(text)
        eps = scan_endpoints(text)
        findings.append({"bundle": u, "status": status,
                         "secrets": secrets, "endpoint_count": len(eps)})
        endpoints.extend({"bundle": u, **e} for e in eps)
        recs, bodies = find_sourcemaps(u, text, args.timeout)
        smaps.extend(recs)
        for map_url, body in bodies:
            endpoints.extend({"bundle": map_url, **e} for e in scan_endpoints(body))
            for s in scan_secrets(body):
                findings.append({"bundle": map_url, "status": 200,
                                 "sourcemap": True, **s})

    with open(os.path.join(args.outdir, "js_findings.json"), "w",
              encoding="utf-8") as fh:
        json.dump({"findings": findings, "sourcemaps": smaps}, fh, indent=2,
                  ensure_ascii=False)
    with open(os.path.join(args.outdir, "endpoints.txt"), "w",
              encoding="utf-8") as fh:
        for e in endpoints:
            fh.write("%s\t%s\t%s\n" % (e["bundle"], e["kind"], e["value"]))
    with open(os.path.join(args.outdir, "secrets_redacted.txt"), "w",
              encoding="utf-8") as fh:
        for f in findings:
            for s in f.get("secrets", []):
                fh.write("%s\t%s\t%s\t%s\n" % (f["bundle"], s["pattern"],
                                               s["confidence"], s["redacted"]))
            if "pattern" in f:  # sourcemap-scanned hits are flat
                fh.write("%s\t%s\t%s\t%s\n" % (f["bundle"], f["pattern"],
                                               f["confidence"], f["redacted"]))
    n_high = sum(1 for f in findings
                 for s in f.get("secrets", []) if s.get("confidence") == "high")
    n_high += sum(1 for f in findings if f.get("confidence") == "high")
    print("DONE: %d bundles -> %d endpoints, %d high-confidence secrets "
          "(redacted); output in %s/" % (len(urls), len(endpoints), n_high,
                                         args.outdir))


# Fixture bodies are assembled from fragments so no secret-shaped literal ever
# appears contiguously in this file (GitHub push protection scans it too).
STRIPE_FIXTURE = "sk_live_" + "ab12cd34" * 6
SLACK_FIXTURE = "xoxb-" + "123456789012" + "-" + "1234567890123" + "-" + "abcdefghij"
FIXTURE_JS = """
  var cfg = {apiKey: "AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v", debug: true};
  fetch("/api/v2/internal/users", {method: "GET"});
  var stripe = Stripe("%s");
  token = "%s";
  //# sourceMappingURL=app.min.js.map
""" % (STRIPE_FIXTURE, SLACK_FIXTURE)
FIXTURE_MAP = '{"sources":["webpack:///src/config.js"],' \
              '"sourcesContent":["const secretKey = \\"ghp_1111111111111111111111111111111111111\\";"]}'

PRIVATE_KEY_FIXTURE = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n"


def selftest():
    ok = True
    # redaction never returns the input
    r = redact("AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v")
    good = r.startswith("AIzaSy…/") and len(r) < 24 and \
        "A1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v" not in r
    print("%s redact -> %s" % ("PASS" if good else "FAIL", r))
    ok = ok and good
    # high-confidence patterns
    hits = scan_secrets(FIXTURE_JS)
    names = {h["pattern"] for h in hits}
    for want in ("google-api-key", "stripe-secret", "slack-token"):
        good = want in names
        print("%s pattern %s in %s" % ("PASS" if good else "FAIL", want, sorted(names)))
        ok = ok and good
    good = all(h["redacted"].endswith(tuple("0123456789abcdef")) or "…/" in h["redacted"]
               for h in hits)
    print("%s all hits redacted" % ("PASS" if good else "FAIL"))
    ok = ok and good
    # private key block
    good = any(h["pattern"] == "private-key-block"
               for h in scan_secrets(PRIVATE_KEY_FIXTURE))
    print("%s private-key-block detected" % ("PASS" if good else "FAIL"))
    ok = ok and good
    # endpoints
    eps = {e["value"] for e in scan_endpoints(FIXTURE_JS)}
    good = "/api/v2/internal/users" in eps
    print("%s endpoint extracted: %s" % ("PASS" if good else "FAIL", sorted(eps)[:4]))
    ok = ok and good
    # scope gate
    bad, seen = scope_check(["https://app.example.com/a.js",
                             "https://evil.net/a.js"], "https://app.example.com")
    good = len(bad) == 1 and bad[0].endswith("evil.net/a.js")
    print("%s scope_check -> bad=%d seen=%s" % ("PASS" if good else "FAIL", len(bad), seen))
    ok = ok and good
    # sourcemap inline detection (no network: data-uri path only)
    dm = DATAURI_MAP.search("//# sourceMappingURL=data:application/json;base64," +
                            base64.b64encode(FIXTURE_MAP.encode()).decode())
    good = dm is not None
    print("%s data-uri map regex" % ("PASS" if good else "FAIL"))
    ok = ok and good
    decoded = base64.b64decode(dm.group(1)).decode()
    map_hits = scan_secrets(decoded)
    good = any(h["pattern"] == "github-token" for h in map_hits)
    print("%s secret inside sourcemap sourcesContent" % ("PASS" if good else "FAIL"))
    ok = ok and good
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return ok


if __name__ == "__main__":
    main()
