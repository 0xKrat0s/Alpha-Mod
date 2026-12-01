#!/usr/bin/env python3
"""cache_probe.py — cache-behavior verdicts and marker differentials (param-miner skill).

Phase 2/3 helper: (a) parse response headers into a cache verdict (offline,
header-only), (b) compare a probe response against a baseline to decide whether
an injected marker changed the response (candidate validation), and (c) detect
an unkeyed input: two probes with different marker values served under one
cache key.

Modes:
  --parse <headers-file>            verdict from raw headers on disk
  --compare <baseline> <probe>      differential ruling (status + body diff)
  --unkeyed <probe-a> <probe-b>     both probes carry different markers; did the
                                    cache serve marker A's response for key B?
  --selftest                        offline end-to-end test, no fixtures needed

Every file is plain text: headers file = header lines; probe/baseline files =
optional first line "<status>" then headers then body (the format `curl -s -D
- -o` style captures are trivially rearranged into).

Usage examples (from SKILL.md Phase 3):
  python3 cache_probe.py --parse recon_params/cdn_response.hdr
  python3 cache_probe.py --compare baselines/list.body probe.body --marker t01
  python3 cache_probe.py --selftest
"""

import argparse
import difflib
import json
import pathlib
import sys

CACHED = "CACHED"
NOT_CACHEABLE = "NOT_CACHEABLE"
NO_EVIDENCE = "NO_EVIDENCE"
CHECK = "CHECK"
CHANGED = "CHANGED"
NOISE = "NOISE"
UNCHANGED = "UNCHANGED"

# Headers that read as "this response came from a cache".
CACHE_HIT_HEADERS = (
    "x-cache",
    "cf-cache-status",
    "x-cacheable",
    "x-varnish",
    "x-drupal-cache",
    "x-fastly-request",
)
AGE_HEADER = "age"

# Headers whose presence forbids caching (deception family closes there).
NO_STORE_HEADERS = ("cache-control", "pragma")

NOISE_HEADERS = ("date", "set-cookie", "server", "x-request-id",
                 "x-amzn-requestid", "x-ratelimit-remaining")


def parse_headers(text):
    """Parse raw header lines into a case-insensitive dict (last value wins)."""
    headers = {}
    for line in text.splitlines():
        line = line.strip()
        if ":" in line and not line.startswith("HTTP/"):
            key, _, val = line.partition(":")
            headers[key.strip().lower()] = val.strip()
    return headers


def cache_verdict(headers):
    """Header-only cache verdict per reference.md § E."""
    h = {k.lower(): v for k, v in headers.items()}
    for key in CACHE_HIT_HEADERS:
        val = h.get(key, "").lower()
        if any(state in val for state in ("hit", "hit,", "yes", "cached")):
            return CACHED, f"{key}: {h.get(key)}"
        if val in ("miss", "no", "bypass", "dyn", "dynamic", "pass"):
            return NO_EVIDENCE, f"{key}: {h.get(key)}"
    age = h.get(AGE_HEADER)
    if age and age.isdigit() and int(age) > 0:
        return CACHED, f"age: {age}"
    cc = h.get("cache-control", "").lower()
    if "no-store" in cc or "private" in cc or h.get("pragma", "").lower() == "no-cache":
        return NOT_CACHEABLE, f"cache-control: {h.get('cache-control', h.get('pragma', ''))}"
    if cc or age is not None or "etag" in h:
        return NO_EVIDENCE, f"cache-control: {h.get('cache-control', '')}"
    return NO_EVIDENCE, "no cache headers present"


def split_capture(path):
    """Split a capture file into (status_line, headers, body).

    Format: optional first line 'HTTP... <status>' or bare '<code>', then
    header lines, then a blank line, then the body.
    """
    text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    status = ""
    headers = {}
    body_start = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not status and (stripped.startswith("HTTP/") or stripped.isdigit()):
            status = stripped
            if status.startswith("HTTP/"):
                # "HTTP/1.1 200 OK" -> "200 OK": compare codes, not protocol tags
                status = status.split(None, 1)[1] if len(status.split(None, 1)) > 1 else status
            body_start = i + 1
            continue
        if stripped == "":
            body_start = i + 1
            break
        if ":" in stripped:
            key, _, val = stripped.partition(":")
            headers[key.strip().lower()] = val.strip()
        body_start = i + 1
    body = "\n".join(lines[body_start:])
    return status, headers, body


def marker_in(marker, text):
    return bool(marker) and marker.lower() in text.lower()


def compare(baseline_path, probe_path, marker=""):
    """Differential ruling for Phase 2 candidate validation."""
    b_status, b_headers, b_body = split_capture(baseline_path)
    p_status, p_headers, p_body = split_capture(probe_path)

    meaningful = []
    if b_status and p_status and b_status != p_status:
        meaningful.append(f"status: {b_status} -> {p_status}")
    for key in set(b_headers) | set(p_headers):
        if key in NOISE_HEADERS:
            continue
        if b_headers.get(key) != p_headers.get(key):
            meaningful.append(f"header {key}: {b_headers.get(key)!r} -> {p_headers.get(key)!r}")
    body_diff = list(difflib.unified_diff(
        b_body.splitlines(), p_body.splitlines(), lineterm="", n=1))
    body_changed = b_body != p_body
    if body_changed:
        meaningful.append(f"body differs ({len(body_diff)} diff lines)")

    if meaningful:
        verdict = CHANGED
    else:
        verdict = UNCHANGED
    return {
        "verdict": verdict,
        "marker_seen": marker_in(marker, p_body) or any(
            marker_in(marker, v) for v in p_headers.values()),
        "meaningful_changes": meaningful,
        "body_diff_head": body_diff[:21],
    }


def unkeyed(probe_a_path, probe_b_path, marker_a, marker_b):
    """Two probes with different markers: was B's response A's cached body?"""
    a_status, a_headers, a_body = split_capture(probe_a_path)
    b_status, b_headers, b_body = split_capture(probe_b_path)
    verdict_b, evidence_b = cache_verdict(b_headers)
    marker_b_in_b = marker_in(marker_b, b_body)
    marker_a_in_b = marker_in(marker_a, b_body)
    if marker_a_in_b and not marker_b_in_b:
        return {
            "verdict": "UNKEYED_INPUT",
            "evidence": evidence_b,
            "detail": "probe B served probe A's marker under B's own request",
        }
    if verdict_b == CACHED and marker_b_in_b:
        return {
            "verdict": CHECK,
            "evidence": evidence_b,
            "detail": "cached but own marker served (sharded/coalescing cache)",
        }
    return {
        "verdict": "KEYED_OR_UNCACHED",
        "evidence": evidence_b,
        "detail": f"cache verdict {verdict_b}; marker A in B: {marker_a_in_b}",
    }


def selftest():
    """Offline end-to-end against fixture captures in a temp dir."""
    import tempfile

    def write_capture(path, status, headers, body):
        lines = [f"HTTP/1.1 {status}"] + [f"{k}: {v}" for k, v in headers.items()] + ["", body]
        pathlib.Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")

    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        # --parse: CDN hit
        hdrs = tmp / "cdn.hdr"
        hdrs.write_text("X-Cache: hit\nAge: 42\nCache-Control: public, max-age=60\n",
                        encoding="utf-8")
        verdict, evidence = cache_verdict(parse_headers(hdrs.read_text(encoding="utf-8")))
        assert verdict == CACHED and "x-cache" in evidence, (verdict, evidence)

        # --parse: no-store
        hdrs2 = tmp / "private.hdr"
        hdrs2.write_text("Cache-Control: no-store\n", encoding="utf-8")
        verdict2, _ = cache_verdict(parse_headers(hdrs2.read_text(encoding="utf-8")))
        assert verdict2 == NOT_CACHEABLE, verdict2

        # --parse: nothing useful
        hdrs3 = tmp / "none.hdr"
        hdrs3.write_text("Content-Type: text/html\n", encoding="utf-8")
        verdict3, _ = cache_verdict(parse_headers(hdrs3.read_text(encoding="utf-8")))
        assert verdict3 == NO_EVIDENCE, verdict3

        # --compare: marker changed the body
        base = tmp / "base.cap"
        probe = tmp / "probe.cap"
        write_capture(base, "200 OK", {"Content-Type": "text/html"},
                      '{"items": [], "total": 0}')
        write_capture(probe, "200 OK", {"Content-Type": "text/html"},
                      '{"items": [], "total": 0, "debug": "t01-ab12 enabled"}')
        res = compare(str(base), str(probe), marker="t01-ab12")
        assert res["verdict"] == CHANGED, res
        assert res["marker_seen"] is True, res

        # --compare: only noise changed
        probe2 = tmp / "probe2.cap"
        write_capture(probe2, "200 OK",
                      {"Date": "Tue, 01 Dec 2026 00:00:00 GMT",
                       "Content-Type": "text/html"},
                      '{"items": [], "total": 0}')
        res2 = compare(str(base), str(probe2))
        assert res2["verdict"] == UNCHANGED, res2

        # --unkeyed: probe B served probe A's marker
        pa = tmp / "pa.cap"
        pb = tmp / "pb.cap"
        write_capture(pa, "200 OK", {"X-Cache": "miss"},
                      "cached-a t03-aaaa reflected")
        write_capture(pb, "200 OK", {"X-Cache": "hit", "Age": "10"},
                      "cached-a t03-aaaa reflected")
        res3 = unkeyed(str(pa), str(pb), "t03-aaaa", "t03-bbbb")
        assert res3["verdict"] == "UNKEYED_INPUT", res3

        # --unkeyed: cached but own marker (coalescing false positive path)
        write_capture(pb, "200 OK", {"X-Cache": "hit", "Age": "10"},
                      "cached-b t03-bbbb reflected")
        res4 = unkeyed(str(pa), str(pb), "t03-aaaa", "t03-bbbb")
        assert res4["verdict"] == CHECK, res4

        # round-trip via --selftest style JSON dump
        json.dumps(res4)
    print("selftest: all assertions passed")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--parse", help="headers file for a cache verdict")
    ap.add_argument("--compare", nargs=2, metavar=("BASELINE", "PROBE"),
                    help="differential ruling")
    ap.add_argument("--marker", default="", help="marker token to look for")
    ap.add_argument("--unkeyed", nargs=2, metavar=("PROBE_A", "PROBE_B"),
                    help="unkeyed-input detection across two probes")
    ap.add_argument("--marker-a", default="", help="marker token used in probe A")
    ap.add_argument("--marker-b", default="", help="marker token used in probe B")
    ap.add_argument("--json", action="store_true", help="print JSON result")
    ap.add_argument("--selftest", action="store_true", help="run offline self-test")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    if args.parse:
        headers = parse_headers(pathlib.Path(args.parse).read_text(encoding="utf-8",
                                                                     errors="replace"))
        verdict, evidence = cache_verdict(headers)
        print(json.dumps({"verdict": verdict, "evidence": evidence}, indent=2))
        return 0
    if args.compare:
        res = compare(args.compare[0], args.compare[1], marker=args.marker)
        print(json.dumps(res, indent=2) if args.json else
              f"verdict: {res['verdict']}  marker_seen: {res['marker_seen']}\n" +
              "\n".join(res["meaningful_changes"] + res["body_diff_head"]))
        return 0
    if args.unkeyed:
        res = unkeyed(args.unkeyed[0], args.unkeyed[1], args.marker_a, args.marker_b)
        print(json.dumps(res, indent=2) if args.json else
              f"verdict: {res['verdict']}  evidence: {res['evidence']}\n{res['detail']}")
        return 0
    ap.error("one of --parse / --compare / --unkeyed / --selftest is required")


if __name__ == "__main__":
    sys.exit(main())
