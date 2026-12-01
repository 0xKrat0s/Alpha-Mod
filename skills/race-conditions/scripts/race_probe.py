#!/usr/bin/env python3
"""
race_probe.py TARGET OUTDIR [--mode parallel|last-byte] [--n 10] [--method POST]
                     [--data STR] [--data-file FILE] [--header "K: V"] [--timeout 10]
                     [--endpoints FILE] [--confirm] [--selftest]

Reference template — not a turnkey product. Adjust headers, auth tokens and the
single-use token (the request you expect the server to accept EXACTLY ONCE) for
the target before running, and note the changes in CHANGES.md.

Race-condition testing playbook, single script:

  parallel   N threads, one threading.Barrier; every thread sends its complete
             request at the barrier release. Works everywhere, jitter ~ms.
  last-byte  N raw sockets; the request is split so only the FINAL byte is held
             back. All prefixes are sent first, then the final bytes go out
             back-to-back in one tight loop, so the server starts parsing every
             request within microseconds. This is the classic last-byte
             synchronization (Turbo Intruder-style) built on the stdlib.
  multi      --endpoints FILE with one "METHOD URL [@bodyfile]" per line; all
             lines fire together at one barrier (cross-endpoint limit races,
             session races: redeem+check, email-verify+use, ...).

The script sends ONE wave of N identical (or N different) requests. It never
loops waves, never retries failed requests, and never raises N to "try harder"
— a race is won by synchronization, not volume.

SCOPE: SCOPE_ORIGINS (comma-separated) must be set and contain the target
origin (every --endpoints line too). Exit 4 = unset, exit 3 = out of scope.
--selftest skips scope (it runs offline against embedded fixtures).

CONFIRM GATE: any method outside GET/HEAD/OPTIONS is state-changing and fires N
times; pass --confirm only after the operator has confirmed the endpoint is
safe to double-fire (your own test account, a single-use token you own). Exit 5
without it.

Stdlib only. --selftest runs the builders/classifiers offline (no network) and
exits non-zero on failure.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse

UA = "Mozilla/5.0 (race-condition-probe; single wave)"
MAX_N = 50          # one wave, hard cap — a race is sync, not volume
MAX_ENDPOINTS = 20  # cap for --endpoints mode
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

CTX = ssl._create_unverified_context()  # evidence probes, self-signed targets


# ---------------------------------------------------------------- scope gate

def scope_origins():
    raw = os.environ.get("SCOPE_ORIGINS", "").strip()
    return [o.strip().rstrip("/").lower() for o in raw.split(",") if o.strip()]


def origin_of(url):
    p = urllib.parse.urlsplit(url)
    netloc = p.netloc.lower()
    default = {"http": ":80", "https": ":443"}.get(p.scheme.lower())
    if default and netloc.endswith(default):
        netloc = netloc[: -len(default)]
    return f"{p.scheme.lower()}://{netloc}"


def check_scope(url, origins):
    if not origins:
        sys.stderr.write("SCOPE_ORIGINS is not set — refusing to run. "
                         "Set it to the comma-separated authorized origins from the task.\n")
        sys.exit(4)
    if origin_of(url) not in origins:
        sys.stderr.write(f"Target origin {origin_of(url)} is not in SCOPE_ORIGINS — aborting.\n")
        sys.exit(3)


# ------------------------------------------------------------ request build

def parse_headers(header_args):
    """['K: V', ...] -> ordered list of (name, value); malformed lines raise."""
    out = []
    for h in header_args or []:
        if ":" not in h:
            raise ValueError(f"header must be 'Name: value', got: {h!r}")
        name, _, value = h.partition(":")
        name, value = name.strip(), value.strip()
        if not name:
            raise ValueError(f"empty header name in {h!r}")
        out.append((name, value))
    return out


def build_request(method, url, header_args=None, body=b""):
    """Build the exact HTTP/1.1 byte sequence one racer sends.

    Returns (request_bytes, meta dict with host/port/scheme/https). Content-Length
    is computed from the body bytes; Connection: close keeps response framing
    simple (read to EOF). User-supplied Host/Content-Type survive; hop-by-hop
    framing headers the transport must own are rejected.
    """
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError(f"target must be an absolute http(s) URL, got: {url!r}")
    if p.username or p.password:
        raise ValueError("target must not carry user info; use an Authorization header")
    path = p.path or "/"
    if p.query:
        path += "?" + p.query
    body = body if isinstance(body, bytes) else str(body).encode("utf-8", "replace")

    default_port = {"http": 80, "https": 443}[p.scheme]
    port = p.port or default_port
    host_header = p.netloc  # includes :port when non-default, as servers expect

    lines = [f"{method} {path} HTTP/1.1"]
    seen = set()
    reserved = {"content-length", "connection", "host"}
    final = [("Host", host_header)]
    for name, value in parse_headers(header_args):
        key = name.lower()
        if key in reserved or key in seen:
            continue  # transport-owned framing (recomputed below); no duplicates
        seen.add(key)
        final.append((name, value))
    final.append(("User-Agent", UA))
    final.append(("Connection", "close"))
    if body:
        final.append(("Content-Length", str(len(body))))
    for name, value in final:
        lines.append(f"{name}: {value}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return head + body, {
        "scheme": p.scheme, "host": p.hostname, "port": port,
        "https": p.scheme == "https", "path": path,
    }


def split_last_byte(req_bytes, hold=1):
    """(prefix, tail) for last-byte synchronization: everything but the final
    `hold` bytes goes out early; the tail is the synchronized release."""
    hold = max(1, min(hold, len(req_bytes) - 1))
    return req_bytes[:-hold], req_bytes[-hold:]


# -------------------------------------------------------------- raw sockets

def _connect(meta, timeout):
    s = socket.create_connection((meta["host"], meta["port"]), timeout=timeout)
    if meta["https"]:
        s = CTX.wrap_socket(s, server_hostname=meta["host"])
    return s


STATUS_RE = re.compile(rb"^HTTP/1\.[01] (\d{3})")


def read_response(sock, timeout=10, max_body=512 * 1024):
    """Read one full response (status, headers, body). Handles Content-Length,
    chunked, and read-to-EOF framing; truncates bodies at max_body bytes."""
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    m = STATUS_RE.match(head)
    status = int(m.group(1)) if m else 0
    headers = {}
    for line in head.split(b"\r\n")[1:]:
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")

    body = rest
    te = headers.get("transfer-encoding", "").lower()
    cl = headers.get("content-length")
    if "chunked" in te:
        while b"\r\n" not in body or not body.endswith(b"\r\n\r\n") and b"0\r\n\r\n" not in body[-5:]:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            body += chunk
            if len(body) > max_body * 4:
                break
        body = _dechunk(body)
    elif cl is not None:
        try:
            want = int(cl)
        except ValueError:
            want = 0
        while len(body) < want:
            chunk = sock.recv(4096)
            if not chunk:
                break
            body += chunk
    else:
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            body += chunk
    truncated = len(body) > max_body
    if truncated:
        body = body[:max_body]
    return status, headers, body, truncated


def _dechunk(data):
    out = b""
    i = 0
    while i < len(data):
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(data[i:j].split(b";")[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        out += data[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return out


# ------------------------------------------------------------------- racing

def race_parallel(meta, req_bytes, n, timeout):
    """N threads, one barrier: each thread opens its own connection and sends
    the complete request at the barrier release."""
    barrier = threading.Barrier(n)
    results = [None] * n
    head, body = _split_head_body(req_bytes)

    def worker(i):
        t0 = time.monotonic()
        try:
            barrier.wait(timeout=timeout)
            if meta["https"]:
                conn = http.client.HTTPSConnection(meta["host"], meta["port"],
                                                   timeout=timeout, context=CTX)
            else:
                conn = http.client.HTTPConnection(meta["host"], meta["port"], timeout=timeout)
            conn.request(_method_of(head), meta["path"], body=body, headers=_headers_of(head))
            r = conn.getresponse()
            data = r.read(max_body := 512 * 1024)
            results[i] = {"status": r.status, "body": data[:max_body],
                          "truncated": len(data) > max_body,
                          "elapsed_ms": int((time.monotonic() - t0) * 1000)}
            conn.close()
        except Exception as e:  # noqa: BLE001 — one racer failing must not kill the wave
            results[i] = {"status": 0, "body": b"", "error": str(e), "truncated": False,
                          "elapsed_ms": int((time.monotonic() - t0) * 1000)}

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout * 2 + 5)
    return [r for r in results if r is not None]


def _split_head_body(req_bytes):
    head, _, body = req_bytes.partition(b"\r\n\r\n")
    return head, body


def _method_of(head):
    return head.split(b" ", 1)[0].decode("latin-1")


def _headers_of(head):
    out = {}
    lines = head.split(b"\r\n")[1:]
    for line in lines:
        if b":" in line:
            k, _, v = line.partition(b":")
            name = k.strip().decode("latin-1")
            if name.lower() not in ("host", "content-length", "connection"):
                out[name] = v.strip().decode("latin-1")
    return out


def race_last_byte(meta, req_bytes, n, timeout):
    """Last-byte synchronization: connect N raw sockets, send every prefix,
    then release all final bytes back-to-back in one tight loop."""
    prefix, tail = split_last_byte(req_bytes)
    socks = []
    try:
        for _ in range(n):
            s = _connect(meta, timeout)
            s.sendall(prefix)
            socks.append(s)
        # synchronized release: the n sendall(tail) calls run back-to-back,
        # microseconds apart; the server cannot start parsing any request
        # before its tail arrives.
        for s in socks:
            s.sendall(tail)
        results = []
        for s in socks:
            t0 = time.monotonic()
            try:
                status, _hdrs, body, truncated = read_response(s, timeout=timeout)
                results.append({"status": status, "body": body, "truncated": truncated,
                                "elapsed_ms": int((time.monotonic() - t0) * 1000)})
            except Exception as e:  # noqa: BLE001
                results.append({"status": 0, "body": b"", "error": str(e),
                                "truncated": False,
                                "elapsed_ms": int((time.monotonic() - t0) * 1000)})
        return results
    finally:
        for s in socks:
            try:
                s.close()
            except OSError:
                pass


# ------------------------------------------------------------- multi endpoint

def parse_endpoints(path, header_args=None):
    """'METHOD URL [@bodyfile]' per line; # comments and blanks ignored."""
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) < 2:
                raise ValueError(f"endpoint line needs 'METHOD URL': {line!r}")
            method, url = parts[0].upper(), parts[1]
            body = b""
            if len(parts) > 2:
                token = parts[2].strip()
                if token.startswith("@"):
                    with open(token[1:], "rb") as bf:
                        body = bf.read()
                else:
                    body = token.encode("utf-8")
            rows.append((method, url, body))
    if not rows:
        raise ValueError("endpoints file has no requests")
    return rows


def race_endpoints(rows, header_args, timeout):
    """All endpoint lines fire together at one barrier (cross-endpoint races)."""
    n = len(rows)
    barrier = threading.Barrier(n)
    results = [None] * n

    def worker(i):
        method, url, body = rows[i]
        t0 = time.monotonic()
        try:
            req, meta = build_request(method, url, header_args, body)
            head, _ = _split_head_body(req)
            barrier.wait(timeout=timeout)
            if meta["https"]:
                conn = http.client.HTTPSConnection(meta["host"], meta["port"],
                                                   timeout=timeout, context=CTX)
            else:
                conn = http.client.HTTPConnection(meta["host"], meta["port"], timeout=timeout)
            conn.request(method, meta["path"], body=body, headers=_headers_of(head))
            r = conn.getresponse()
            data = r.read(512 * 1024)
            results[i] = {"method": method, "url": url, "status": r.status,
                          "body": data[:512 * 1024], "truncated": len(data) > 512 * 1024,
                          "elapsed_ms": int((time.monotonic() - t0) * 1000)}
            conn.close()
        except Exception as e:  # noqa: BLE001
            results[i] = {"method": method, "url": url, "status": 0, "body": b"",
                          "error": str(e), "truncated": False,
                          "elapsed_ms": int((time.monotonic() - t0) * 1000)}

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=timeout * 2 + 5)
    return [r for r in results if r is not None]


# ------------------------------------------------------------- classification

SUCCESS_RE = re.compile(r"^2\d\d$")


def summarize(responses, expected="single"):
    """Classify one wave. expected='single' means exactly one request should
    succeed (single-use token, one gift redemption); 'multi' means several
    successes are legitimate (e.g. limit ceiling > 1) and the verdict reports
    the observed count instead of a race hit."""
    total = len(responses)
    counts = {}
    for r in responses:
        counts[str(r["status"])] = counts.get(str(r["status"]), 0) + 1
    ok = [r for r in responses if SUCCESS_RE.match(str(r["status"]))]
    fps = {hashlib.sha256((r.get("body") or b"")).hexdigest()[:16] for r in responses}
    if expected == "single":
        verdict = "RACE_HIT" if len(ok) >= 2 else ("NO_HIT" if len(ok) == 0 else "LIKELY_SINGLE")
    else:
        verdict = f"OK_COUNT_{len(ok)}"
    return {"sent": total, "status_counts": counts, "successes": len(ok),
            "distinct_response_hashes": len(fps), "verdict": verdict}


def evidence_lines(responses, limit=8):
    """≤ limit short evidence lines: status + timing + 96-char body excerpt."""
    out = []
    for r in responses[:limit]:
        excerpt = (r.get("body") or b"").decode("utf-8", "replace").replace("\n", " ")[:96]
        err = f" error={r['error']}" if r.get("error") else ""
        out.append(f"status={r['status']} {r.get('elapsed_ms', '?')}ms{err} body: {excerpt}")
    return out


# ------------------------------------------------------------------- selftest

def selftest():
    ok = True

    def check(cond, msg):
        nonlocal ok
        print(("PASS " if cond else "FAIL ") + msg)
        ok = ok and bool(cond)

    req, meta = build_request("POST", "https://api.example.com/x/redeem?tid=7",
                              ["Content-Type: application/json", "Authorization: Bearer t"],
                              b'{"token":"one"}')
    check(req.startswith(b"POST /x/redeem?tid=7 HTTP/1.1\r\n"), "request line keeps path+query")
    check(b"Host: api.example.com" in req, "Host header derived from URL")
    check(b"Content-Length: 15\r\n" in req, "Content-Length computed from body bytes")
    check(b"Connection: close" in req, "Connection: close for simple framing")
    check(b"content-length: 999" not in req.lower() or b"Content-Length: 15\r\nContent-Type" in req,
          "user framing headers do not collide with computed ones")
    check(meta["https"] and meta["port"] == 443, "https meta default port 443")
    req2, meta2 = build_request("GET", "http://127.0.0.1:8099/once")
    check(meta2["port"] == 8099 and not meta2["https"], "explicit port kept, http flag")

    prefix, tail = split_last_byte(req, 1)
    check(prefix + tail == req, "split_last_byte reassembles the exact bytes")
    check(len(tail) == 1, "default hold is exactly 1 byte")
    p2, t2 = split_last_byte(req[:5], 3)
    check(p2 + t2 == req[:5] and len(t2) == 3, "hold clamped to len-1")

    try:
        parse_headers(["NoColonHere"])
        check(False, "malformed header raises")
    except ValueError:
        check(True, "malformed header raises")

    try:
        build_request("POST", "http://user:pw@example.com/")
        check(False, "userinfo URL rejected")
    except ValueError:
        check(True, "userinfo URL rejected")

    rs = [{"status": 200, "body": b"a", "elapsed_ms": 5},
          {"status": 200, "body": b"a", "elapsed_ms": 6},
          {"status": 409, "body": b"used", "elapsed_ms": 7}]
    s = summarize(rs, "single")
    check(s["verdict"] == "RACE_HIT" and s["successes"] == 2, "2x2xx on single-use token = RACE_HIT")
    s1 = summarize([rs[2], {"status": 200, "body": b"a", "elapsed_ms": 1}], "single")
    check(s1["verdict"] == "LIKELY_SINGLE", "1x2xx on single-use token = LIKELY_SINGLE")
    s0 = summarize([{"status": 409, "body": b"u", "elapsed_ms": 1}] * 3, "single")
    check(s0["verdict"] == "NO_HIT", "0x2xx = NO_HIT")
    check(s0["distinct_response_hashes"] == 1, "identical bodies collapse to one hash")
    sm = summarize(rs, "multi")
    check(sm["verdict"] == "OK_COUNT_2", "multi mode reports count, not race hit")
    ev = evidence_lines(rs)
    check(len(ev) == 3 and ev[0].startswith("status=200") and "body:" in ev[0],
          "evidence lines carry status + excerpt")

    ep = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_selftest_ep.txt")
    bf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_selftest_body.txt")
    with open(bf, "w", encoding="utf-8") as fh:
        fh.write('{"k":1}')
    with open(ep, "w", encoding="utf-8") as fh:
        fh.write("# comment\nGET http://a.example.com/one\nPOST http://b.example.com/two @" + bf + "\n")
    rows = parse_endpoints(ep)
    check(len(rows) == 2 and rows[0][0] == "GET" and rows[1][2] == b'{"k":1}',
          "endpoints file parsed, comment skipped, @bodyfile read")
    os.unlink(ep)
    os.unlink(bf)

    print("selftest:", "OK" if ok else "FAILED")
    return 0 if ok else 1


# ---------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="single-wave race-condition probe (reference template)")
    ap.add_argument("target", nargs="?", help="absolute http(s) URL of the single-use endpoint")
    ap.add_argument("outdir", nargs="?", help="OUTDIR for race_results.json")
    ap.add_argument("--mode", choices=("parallel", "last-byte"), default="parallel")
    ap.add_argument("--n", type=int, default=10, help="requests in the wave (cap %d)" % MAX_N)
    ap.add_argument("--method", default="POST")
    ap.add_argument("--data", default="", help="request body string")
    ap.add_argument("--data-file", default="", help="request body read from file (bytes)")
    ap.add_argument("--header", action="append", default=[], help="'Name: value' (repeatable)")
    ap.add_argument("--endpoints", default="", help="multi-endpoint mode: file of 'METHOD URL [@body]' lines")
    ap.add_argument("--expected", choices=("single", "multi"), default="single",
                    help="single: exactly one success expected; multi: count successes")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--confirm", action="store_true",
                    help="confirm the endpoint may fire N state-changing requests")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(selftest())

    origins = scope_origins()
    header_args = args.header
    body = b""
    if args.data_file:
        with open(args.data_file, "rb") as fh:
            body = fh.read()
    elif args.data:
        body = args.data.encode("utf-8")

    if args.endpoints:
        rows = parse_endpoints(args.endpoints, header_args)
        if len(rows) > MAX_ENDPOINTS:
            sys.stderr.write(f"--endpoints file has {len(rows)} lines; cap is {MAX_ENDPOINTS}.\n")
            sys.exit(2)
        for method, url, _b in rows:
            check_scope(url, origins)
            if method not in SAFE_METHODS and not args.confirm:
                sys.stderr.write("State-changing methods fire N requests in one wave. Get the "
                                 "operator's OK for double-firing this endpoint, then pass --confirm.\n")
                sys.exit(5)
        results = race_endpoints(rows, header_args, args.timeout)
        target = "multi-endpoint (%d lines)" % len(rows)
    else:
        if not args.target or not args.outdir:
            ap.error("target and outdir are required (or --selftest)")
        check_scope(args.target, origins)
        if args.method.upper() not in SAFE_METHODS and not args.confirm:
            sys.stderr.write("Method %s fires N identical state-changing requests in one wave. "
                             "Confirm with the operator that double-firing this endpoint is safe "
                             "(own test account, single-use token you own), then pass --confirm.\n"
                             % args.method.upper())
            sys.exit(5)
        if not 1 <= args.n <= MAX_N:
            sys.stderr.write(f"--n must be between 1 and {MAX_N}: a race is won by "
                             "synchronization, not volume.\n")
            sys.exit(2)
        req, meta = build_request(args.method.upper(), args.target, header_args, body)
        t0 = time.monotonic()
        if args.mode == "last-byte":
            results = race_last_byte(meta, req, args.n, args.timeout)
        else:
            results = race_parallel(meta, req, args.n, args.timeout)
        target = args.target

    summary = summarize(results, args.expected)
    record = {"target": target, "mode": "multi-endpoint" if args.endpoints else args.mode,
              "n": len(results), "summary": summary,
              "evidence": evidence_lines(results),
              "responses": [{"status": r["status"],
                             "elapsed_ms": r.get("elapsed_ms"),
                             "body_len": len(r.get("body") or b""),
                             "truncated": r.get("truncated", False),
                             "body_sha16": hashlib.sha256(r.get("body") or b"").hexdigest()[:16],
                             "error": r.get("error")}
                            for r in results]}
    os.makedirs(args.outdir, exist_ok=True) if args.outdir else None
    if args.outdir:
        out_path = os.path.join(args.outdir, "race_results.json")
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)

    print(f"target: {target}")
    print(f"mode: {record['mode']}  wave: {record['n']} requests")
    print(f"status counts: {summary['status_counts']}")
    print(f"verdict: {summary['verdict']}  (successes={summary['successes']}, "
          f"distinct_bodies={summary['distinct_response_hashes']})")
    for line in record["evidence"]:
        print("  " + line)
    if args.outdir:
        print(f"results: {out_path}")
    sys.exit(0)


if __name__ == "__main__":
    main()
