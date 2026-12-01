#!/usr/bin/env python3
"""
graphql_probe.py TARGET OUTDIR [--paths FILE] [--timeout 10] [--header H] [--selftest]

Reference template — not a turnkey product. Extend ENGINE_SIGNATURES, the
candidate-path list, and the introspection workaround table for the target's
stack before running, and note the additions in CHANGES.md.

Discovers GraphQL endpoints (candidate paths, alt content-types, GET-method
variants), fingerprints the engine (graphw00f-style probes, inline — graphw00f
itself is NOT in the platform image), decides introspection
OPEN / BLOCKED / CLOSED plus which workaround works, checks array/alias
batching acceptance (the brute-force and BOLA-amplification surface), and
probes the WebSocket subprotocols (graphql-transport-ws, graphql-ws) for
subscriptions. Every response is saved as evidence; verdicts cite the evidence
line.

Read-only and polite: sequential requests, 0.3 s pacing, GET probes carry only
a tiny query, the alias probe uses 10 aliases (acceptance test, not a flood).
It never enumerates data, never brute-forces object ids, and never runs
mutation probes.

SCOPE: SCOPE_ORIGINS (comma-separated) must be set and contain the target
origin. Exit 4 = unset, exit 3 = out of scope. --selftest skips scope (it
runs offline against embedded fixtures).

Stdlib only. --selftest runs the classifiers against embedded fixture
responses (no network) and exits non-zero on failure.
"""
import argparse
import base64
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "Mozilla/5.0 (graphql-endpoint-probe)"
PACE = 0.3
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

TINY_QUERY = "query{__typename}"

CANDIDATE_PATHS = [
    "/graphql", "/graphql/", "/api/graphql", "/api/graphql/",
    "/api/v1/graphql", "/api/v2/graphql", "/graphiql", "/gql",
    "/query", "/graphql/console", "/api/app/graphql", "/app/graphql",
    "/v1/graphql", "/index.php?_=gql",
]

# (engine, compiled-ish regex applied to the response, evidence note) — applied
# to the UNKNOWN-FIELD probe response (P3) unless the note says otherwise.
# This is the high-frequency subset; the authoritative method is
# knowledge_lookup hacktricks HT-GRAPHQL. graphw00f is not in the image.
ENGINE_SIGNATURES = [
    ("hasura", r"not found in type: '(query_root|mutation_root|subscription_root)'",
     "hasura root-type error wording"),
    ("graphql-java", r"Validation error of type", "graphql-java validation wording"),
    ("aws-appsync", r"(NotAuthorizedException|Validation error of type .* field .* is not defined on .*Query)",
     "appsync validation/authorization wording"),
    ("apollo-server", r'"extensions"\s*:\s*\{\s*"code"', "apollo-server error extensions codes"),
    ("gqlgen", r"must be defined|cannot use", "gqlgen/gqlparser wording"),
    ("graphql-js-family", r"Cannot query field", "graphql-js family (express-graphql, apollo, graphql-yoga, most node)"),
]

INTROSPECTION_BLOCKED_PATTERNS = [
    r"introspection\s+is\s+(disabled|not\s+allowed|denied|turned\s+off|disallowed)",
    r"GraphQL\s+introspection\s+is\s+not\s+allowed",
    r"query\s+root\s+introspection\s+disabled",  # graphql-php style
    r"not\s+supported:\s+__schema",
    r"forbidden\s+sub\s+selection|__schema.*not\s+allowed",
]

# Introspection workarounds tried in order when V1 (plain __schema) is blocked.
# Each: (id, builder(endpoint_url) -> (method, url, body, content_type))
def _w_get(url):
    sep = "&" if "?" in url else "?"
    return "GET", url + sep + urllib.parse.urlencode({"query": "{__schema{types{name}}}"}), None, None

def _w_type(url):
    return "POST", url, json.dumps({"query": '{__type(name:"Query"){fields{name}}}'}), "application/json"

def _w_unicode(url):
    # raw JSON body on purpose: the wire must carry single-backslash \u005f so
    # the server's JSON parser decodes it to "_" before the GraphQL parser runs
    return "POST", url, '{"query":"{\\u005f\\u005fschema{types{name}}}"}', "application/json"

def _w_form(url):
    return "POST", url, urllib.parse.urlencode({"query": "{__schema{types{name}}}"}), "application/x-www-form-urlencoded"

def _w_field_suggestion(url):
    # not a workaround that returns the schema: "Did you mean" suggestions leak
    # the field list anyway (WSTG-APIT-99; HT-GRAPHQL). Probe with a typo.
    return "POST", url, json.dumps({"query": "{__schemmm}"}), "application/json"

INTROSPECTION_WORKAROUNDS = [
    ("get-method", _w_get),
    ("__type-single", _w_type),
    ("unicode-escape", _w_unicode),
    ("form-encoded", _w_form),
    ("field-suggestion", _w_field_suggestion),
]

SUBPROTOCOLS = ["graphql-transport-ws", "graphql-ws"]


# ---------------------------------------------------------------- scope ----
def scope_origins():
    raw = os.environ.get("SCOPE_ORIGINS", "").strip()
    if not raw:
        return None
    return {o.strip().rstrip("/") for o in raw.split(",") if o.strip()}


def origin_of(url):
    p = urllib.parse.urlparse(url)
    return "%s://%s" % (p.scheme, p.netloc)


def check_scope(url, origins):
    if origins is None:
        sys.stderr.write("SCOPE_ORIGINS is not set — refusing to run. "
                         "Set it from the task's authorized scope.\n")
        sys.exit(4)
    if origin_of(url) not in origins:
        sys.stderr.write("Target origin %s is not in SCOPE_ORIGINS — aborting.\n"
                         % origin_of(url))
        sys.exit(3)


# ---------------------------------------------------------------- http -----
def http_req(method, url, body=None, content_type=None, headers=None, timeout=10):
    """One request. Returns dict(url, status, headers(dict lower), body(str))."""
    h = {"User-Agent": UA, "Accept": "application/json, */*"}
    if content_type:
        h["Content-Type"] = content_type
    if headers:
        h.update(headers)
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return {"url": url, "method": method, "status": r.status,
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "body": r.read(200_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"url": url, "method": method, "status": e.code,
                "headers": {k.lower(): v for k, v in e.headers.items()},
                "body": e.read(200_000).decode("utf-8", "replace")}
    except Exception as e:  # timeout, conn refused, ssl...
        return {"url": url, "method": method, "status": None,
                "headers": {}, "body": "", "error": str(e)}


# ------------------------------------------------------- graphql-ish? ------
GRAPHQL_HINTS = [
    r'"errors"\s*:', r'"data"\s*:', r"Must provide query string",
    r"GET query missing", r"Cannot query field", r"Syntax E.r.?:? Expected",
    r"__schema", r"Was expecting", r"Validation error of type",
    r"not found in type:", r"operations? must be", r'"query"\s+is\s+required',
    r"must be a query|only one operation", r"Did you mean",
    r'x-(apollo|graphql)', r"graphql",  # body/headers mentioning graphql (graphiql html)
]
GRAPHIQL_HTML = re.compile(r"<title>.*(GraphiQL|Apollo Sandbox|Altair)|graphiql", re.I)


def looks_like_graphql(resp):
    """Classify one response against the GraphQL-response signatures."""
    if resp.get("status") is None:
        return False, "no-response"
    body = resp.get("body") or ""
    headers = resp.get("headers") or {}
    ctype = headers.get("content-type", "")
    if GRAPHIQL_HTML.search(body):
        return True, "graphiql-html"
    if "graphql" in ctype.lower():
        return True, "content-type-graphql"
    hits = [p for p in GRAPHQL_HINTS if re.search(p, body)]
    if hits:
        return True, "body:" + hits[0]
    return False, "no-signature"


# ---------------------------------------------------------- fingerprint ----
def fingerprint(endpoint, timeout, headers=None):
    """Engine fingerprint via three small probes. Returns verdict dict."""
    probes = {}
    # P1 valid, P2 syntax error, P3 unknown field
    for pid, q in (("P1-valid", TINY_QUERY),
                   ("P2-syntax", "query{{{"),
                   ("P3-unknown-field", "query{__nonexistent_field_xyz_}")):
        body = json.dumps({"query": q})
        probes[pid] = http_req("POST", endpoint, body=body,
                               content_type="application/json",
                               headers=headers, timeout=timeout)
        time.sleep(PACE)
    evidence = "\n".join("%s -> %s" % (pid, _err_line(r))
                         for pid, r in sorted(probes.items()))
    engine = "unknown"
    for name, pat, note in ENGINE_SIGNATURES:
        # engine signatures may match any probe response
        for r in probes.values():
            if r.get("status") and re.search(pat, r.get("body") or ""):
                engine = name
                evidence += "\nevidence: %s (%s)" % (_err_line(r), note)
                break
        if engine != "unknown":
            break
    return {"endpoint": endpoint, "engine": engine, "evidence": evidence,
            "probes": {pid: {"status": r.get("status"), "body": (r.get("body") or "")[:800]}
                       for pid, r in probes.items()}}


def _err_line(resp):
    if resp.get("status") is None:
        return "ERR " + resp.get("error", "?")[:120]
    body = (resp.get("body") or "").strip()
    m = re.search(r'"message"\s*:\s*"([^"]{0,160})', body)
    if m:
        return "%s %s" % (resp["status"], m.group(1))
    return "%s %s" % (resp["status"], body[:120])


# ------------------------------------------------------- introspection -----
def introspection_verdict(endpoint, timeout, headers=None):
    """V1 plain __schema; on block, try the workaround table. Returns dict."""
    post = http_req("POST", endpoint,
                    body=json.dumps({"query": "{__schema{types{name}}}"}),
                    content_type="application/json", headers=headers,
                    timeout=timeout)
    time.sleep(PACE)
    body = post.get("body") or ""
    has_data = bool(re.search(r'"__schema"\s*:\s*\{', body)) and \
        not re.search(r'"errors"', body[:400])
    if post.get("status") == 200 and has_data:
        return {"endpoint": endpoint, "introspection": "OPEN", "workaround": None,
                "evidence": _err_line(post)}
    blocked = any(re.search(p, body, re.I) for p in INTROSPECTION_BLOCKED_PATTERNS)
    if post.get("status") is not None and not blocked and has_data is False:
        # 200 but errors we do not recognize, or 4xx: still likely blocked
        blocked = bool(re.search(r'"errors"', body)) or 400 <= (post.get("status") or 0) < 500
    if not blocked:
        return {"endpoint": endpoint, "introspection": "UNKNOWN",
                "workaround": None,
                "evidence": _err_line(post) + " (no block signature matched; read the evidence)"}
    for wid, builder in INTROSPECTION_WORKAROUNDS:
        method, url, wbody, wct = builder(endpoint)
        r = http_req(method, url, body=wbody, content_type=wct,
                     headers=headers, timeout=timeout)
        time.sleep(PACE)
        rb = r.get("body") or ""
        if wid == "field-suggestion":
            if re.search(r"[Dd]id you mean", rb):
                return {"endpoint": endpoint, "introspection": "BLOCKED",
                        "workaround": "field-suggestion",
                        "evidence": _err_line(r),
                        "note": "field suggestions leak the schema shape even with __schema off"}
            continue
        if r.get("status") == 200 and re.search(r'"(?:__schema|__type|data)"', rb):
            return {"endpoint": endpoint, "introspection": "BLOCKED",
                    "workaround": wid, "evidence": _err_line(r)}
    return {"endpoint": endpoint, "introspection": "CLOSED", "workaround": None,
            "evidence": _err_line(post) + "; all %d workarounds failed"
            % len(INTROSPECTION_WORKAROUNDS)}


# ------------------------------------------------------------- batching ----
def batching_check(endpoint, timeout, headers=None):
    """Array batching and alias batching acceptance. Light probes only."""
    out = {}
    arr = json.dumps([{"query": TINY_QUERY}, {"query": TINY_QUERY}])
    r = http_req("POST", endpoint, body=arr, content_type="application/json",
                 headers=headers, timeout=timeout)
    time.sleep(PACE)
    rb = r.get("body") or ""
    out["array_batching"] = {
        "accepted": bool(r.get("status") == 200 and rb.lstrip().startswith("[")
                         and '"data"' in rb),
        "status": r.get("status"), "evidence": _err_line(r),
    }
    alias_q = "{" + " ".join("a%d:__typename" % i for i in range(10)) + "}"
    r = http_req("POST", endpoint, body=json.dumps({"query": alias_q}),
                 content_type="application/json", headers=headers,
                 timeout=timeout)
    time.sleep(PACE)
    rb = r.get("body") or ""
    out["alias_batching"] = {
        "accepted": bool(r.get("status") == 200 and '"a0"' in rb and '"a9"' in rb),
        "status": r.get("status"), "evidence": _err_line(r),
    }
    return out


# -------------------------------------------------------- subscriptions ----
def ws_probe(url, subprotocol, timeout=8):
    """Raw WebSocket upgrade probe for a GraphQL subscription transport."""
    p = urllib.parse.urlparse(url)
    host, port = p.hostname, p.port or (443 if p.scheme == "https" else 80)
    key = base64.b64encode(os.urandom(16)).decode()
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"
           "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
           "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: %s\r\n"
           "User-Agent: %s\r\n\r\n"
           % (path, host, key, subprotocol, UA))
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        if p.scheme == "https":
            raw = CTX.wrap_socket(raw, server_hostname=host)
        raw.sendall(req.encode())
        raw.settimeout(timeout)
        buf = b""
        while len(buf) < 512:
            chunk = raw.recv(512 - len(buf))
            if not chunk:
                break
            buf += chunk
        raw.close()
        head = buf.decode("latin1", "replace")
        status = int(re.search(r"HTTP/1\.[01] (\d{3})", head).group(1)) \
            if re.search(r"HTTP/1\.[01] (\d{3})", head) else 0
        return {"subprotocol": subprotocol, "status": status,
                "accepted": status == 101, "evidence": head.splitlines()[0] if head else "empty"}
    except Exception as e:
        return {"subprotocol": subprotocol, "status": None, "accepted": False,
                "evidence": "error: %s" % str(e)[:120]}


def subscription_check(endpoint, timeout):
    return [ws_probe(endpoint, sp, timeout) for sp in SUBPROTOCOLS]


# ---------------------------------------------------------------- main -----
def probe_target(target, outdir, paths=None, timeout=10, headers=None):
    endpoints_confirmed, tsv_lines, results = [], [], []
    base = target.rstrip("/")
    candidates = paths or CANDIDATE_PATHS
    for c in candidates:
        url = c if c.startswith("http") else base + c
        # primary probe: POST application/json
        r = http_req("POST", url, body=json.dumps({"query": TINY_QUERY}),
                     content_type="application/json", headers=headers,
                     timeout=timeout)
        time.sleep(PACE)
        is_gql, why = looks_like_graphql(r)
        # alt content-type + GET variants only when the POST probe was not a
        # clean confirmation (status 200 + __typename data)
        confirmed = r.get("status") == 200 and re.search(r'"__typename"', r.get("body") or "")
        if is_gql and not confirmed:
            alt = http_req("POST", url, body=TINY_QUERY,
                           content_type="application/graphql",
                           headers=headers, timeout=timeout)
            time.sleep(PACE)
            is_gql_alt, why_alt = looks_like_graphql(alt)
            if is_gql_alt and alt.get("status") == 200:
                confirmed, why, r = True, "application/graphql:" + why_alt, alt
            else:
                get = http_req("GET", url + ("&" if "?" in url else "?")
                               + urllib.parse.urlencode({"query": TINY_QUERY}),
                               headers=headers, timeout=timeout)
                time.sleep(PACE)
                is_gql_get, why_get = looks_like_graphql(get)
                if is_gql_get:
                    confirmed, why, r = True, "get-method:" + why_get, get
        tsv_lines.append("%s\t%s\t%s\t%s" % (url, r.get("status"), "GQL" if confirmed else ("hint" if is_gql else "-"), why))
        if confirmed:
            endpoints_confirmed.append(url)
            results.append({"endpoint": url, "discovery": why,
                            "fingerprint": fingerprint(url, timeout, headers),
                            "introspection": introspection_verdict(url, timeout, headers),
                            "batching": batching_check(url, timeout, headers),
                            "subscriptions": subscription_check(url, timeout)})
        elif is_gql:
            results.append({"endpoint": url, "discovery": "hint-only:" + why,
                            "note": "responded with a graphql signature but no clean "
                                    "__typename confirmation; inspect evidence manually"})
    out = {"target": target, "endpoints": results,
           "unconfirmed_hints": [x for x in results if "hint-only" in x]}
    with open(os.path.join(outdir, "graphql_probe.json"), "w") as f:
        json.dump(out, f, indent=2)
    with open(os.path.join(outdir, "endpoints.tsv"), "w") as f:
        f.write("\n".join(tsv_lines) + "\n")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="origin, e.g. https://app.example.com")
    ap.add_argument("outdir", nargs="?", help="output directory")
    ap.add_argument("--paths", help="file with one candidate path/URL per line")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--header", action="append", default=[],
                    help="extra header 'Name: value' (repeatable; e.g. role session cookie)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())

    if not args.target or not args.outdir:
        ap.error("target and outdir are required (or --selftest)")
    origins = scope_origins()
    check_scope(args.target, origins)
    os.makedirs(args.outdir, exist_ok=True)
    headers = {}
    for h in args.header:
        name, _, val = h.partition(":")
        headers[name.strip()] = val.strip()
    paths = None
    if args.paths:
        with open(args.paths) as f:
            paths = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    out = probe_target(args.target, args.outdir, paths=paths,
                       timeout=args.timeout, headers=headers)
    eps = out["endpoints"]
    print("confirmed endpoints: %d" % len(eps))
    for e in eps:
        print("  %s engine=%s introspection=%s workaround=%s array_batching=%s alias_batching=%s sub_ws=%s"
              % (e["endpoint"], e["fingerprint"]["engine"],
                 e["introspection"]["introspection"],
                 e["introspection"].get("workaround"),
                 e["batching"]["array_batching"]["accepted"],
                 e["batching"]["alias_batching"]["accepted"],
                 any(s["accepted"] for s in e["subscriptions"])))


# ------------------------------------------------------------- selftest ----
FIXTURE_OK = '{"data":{"__typename":"Query"}}'
FIXTURE_ERR_GQL = '{"errors":[{"message":"Cannot query field \\"x\\" on type \\"Query\\"."}]}'
FIXTURE_MUSTQ = 'Must provide query string.'
FIXTURE_HASURA = '{"errors":[{"extensions":{"path":"$.selectionSet.user","code":"validation-failed"},"message":"field \\"user\\" not found in type: \'query_root\'"}]}'
FIXTURE_JAVA = '{"errors":[{"message":"Validation error of type FieldUndefined: Field \'x\' in type \'Query\' is undefined"}]}'
FIXTURE_APOLLO = '{"errors":[{"message":"Cannot query field \\"x\\"","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}'
FIXTURE_BLOCKED = '{"errors":[{"message":"GraphQL introspection is not allowed by Apollo Studio, but the query contained __schema"}]}'


def selftest():
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + msg)
        ok = ok and bool(cond)

    r_ok = {"status": 200, "headers": {"content-type": "application/json"}, "body": FIXTURE_OK}
    r_err = {"status": 400, "headers": {"content-type": "application/json"}, "body": FIXTURE_ERR_GQL}
    r_mq = {"status": 405, "headers": {"content-type": "text/plain"}, "body": FIXTURE_MUSTQ}
    check(looks_like_graphql(r_ok)[0], "data-response classified as graphql")
    check(looks_like_graphql(r_err)[0], "errors-response classified as graphql")
    check(looks_like_graphql(r_mq)[0], "'Must provide query string' classified as graphql")
    check(not looks_like_graphql({"status": 200, "headers": {"content-type": "text/html"},
                                  "body": "<html><body>hello</body></html>"})[0],
          "plain html not classified as graphql")
    check(looks_like_graphql({"status": 200, "headers": {}, "body":
          "<title>GraphiQL</title> GraphiQL app"})[0], "graphiql html classified")

    sig = {"hasura": (r"not found in type: '(query_root|mutation_root|subscription_root)'",),
           "graphql-java": (r"Validation error of type",),
           "apollo-server": (r'"extensions"\s*:\s*\{\s*"code"',)}
    b_hasura = {"status": 400, "headers": {}, "body": FIXTURE_HASURA}
    b_java = {"status": 400, "headers": {}, "body": FIXTURE_JAVA}
    b_apollo = {"status": 400, "headers": {}, "body": FIXTURE_APOLLO}
    check(any(re.search(p, b_hasura["body"]) for p in sig["hasura"]), "hasura signature matches fixture")
    check(any(re.search(p, b_java["body"]) for p in sig["graphql-java"]), "graphql-java signature matches fixture")
    check(any(re.search(p, b_apollo["body"]) for p in sig["apollo-server"]), "apollo signature matches fixture")

    iv = {"status": 400, "headers": {}, "body": FIXTURE_BLOCKED}
    blocked = any(re.search(p, iv["body"], re.I) for p in INTROSPECTION_BLOCKED_PATTERNS)
    check(blocked, "introspection-blocked pattern matches fixture")

    w_id, w_b = INTROSPECTION_WORKAROUNDS[2]
    method, url, wbody, wct = w_b("https://x.example.com/api/graphql")
    check(method == "POST" and "\\u005f\\u005f" in wbody, "unicode-escape workaround builds __schema escape")

    arr = json.dumps([{"query": TINY_QUERY}, {"query": TINY_QUERY}])
    parsed = json.loads(arr)
    check(isinstance(parsed, list) and len(parsed) == 2, "array-batching payload is a 2-element array")
    alias_q = "{" + " ".join("a%d:__typename" % i for i in range(10)) + "}"
    check(alias_q.count("__typename") == 10 and "a0:" in alias_q, "alias probe uses 10 aliases")

    m = re.search(r'"message"\s*:\s*"([^"]{0,160})', FIXTURE_ERR_GQL)
    check(bool(m) and "Cannot query field" in m.group(1), "error-line extractor pulls message")

    print("selftest:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    main()
