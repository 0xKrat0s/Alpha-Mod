#!/usr/bin/env node
"use strict";
/*
 * ws_handshake_probe.js TARGET_URL OUTDIR [options]
 *
 * Reference template — not a turnkey product. Tune ORIGIN_VARIANTS and the
 * header set for the target before running; note changes in CHANGES.md.
 *
 * Replays a WebSocket upgrade handshake against the target with a set of
 * origin variants to test whether the server enforces Origin (the only
 * cross-origin gate on a WS handshake — no CORS preflight applies). Uses a
 * raw TCP/TLS socket so every header, including Origin, is fully controlled
 * (client WebSocket APIs forbid setting Origin; do NOT try to probe with a
 * browser-style WebSocket client — it would silently send the wrong origin).
 *
 * Scope gate: SCOPE_ORIGINS (comma-separated, e.g. "https://api.example.com")
 * must be set and must contain the target host — exit 4 when unset, exit 3
 * when the target is out of scope. An aborted run is a stop-and-think signal.
 *
 * Variants (default):
 *   baseline        Origin: https://<host>          (sanity: should be 101)
 *   none            no Origin header at all
 *   hostile         https://evil.example
 *   null            Origin: null (sandboxed iframe)
 *   prefix-bypass   https://<host>.evil.example     (startsWith-style checks)
 *   suffix-bypass   https://evil<registrable-host>  (endsWith-style checks)
 *   scheme-downgrade http://<host>
 *
 * Verdict semantics (do not overclaim):
 *   - a 101 from a hostile origin is a CANDIDATE, not a confirmed finding;
 *     the server may still ignore the socket, require a first-frame token,
 *     or refuse to stream authenticated data
 *   - confirmation requires in-band proof that the connection is
 *     authenticated with the cookie jar provided (--cookie) and returns
 *     task-account data; pair the probe output with the offline
 *     ws_frame_analyzer.py classification before reporting
 *
 * Options:
 *   --cookie "k=v; k2=v2"   task-account session cookie(s) to attach
 *   --header "Name: value"  extra handshake header (repeatable)
 *   --message <text>        one benign text frame to send after a 101
 *   --wait-ms <ms>          read window after 101 (default 3000)
 *   --variants a,b,c        subset of the default variant list
 *   --selftest              offline checks against fixtures (no network)
 *
 * Outputs in OUTDIR: ws_probe.json (full), ws_probe.tsv (variant table).
 * Sequential, one handshake per variant, 500 ms spacing — never parallelize.
 */
const fs = require("fs");
const path = require("path");
const tls = require("tls");
const net = require("net");
const crypto = require("crypto");

const ORIGIN_VARIANTS = ["baseline", "none", "hostile", "null",
  "prefix-bypass", "suffix-bypass", "scheme-downgrade"];

function parseWsUrl(raw) {
  const m = /^(wss|ws):\/\/([^/:?]+)(?::(\d+))?(\/[^\s]*)?$/.exec(raw);
  if (!m) return null;
  const secure = m[1] === "wss";
  const host = m[2];
  const port = m[3] ? parseInt(m[3], 10) : (secure ? 443 : 80);
  const p = m[4] || "/";
  return { secure, host, port, path: p, origin: (secure ? "https://" : "http://") + host };
}

function scopeHosts(scopeEnv) {
  return scopeEnv.split(",").map(s => s.trim()).filter(Boolean)
    .map(s => s.replace(/^https?:\/\//, "").replace(/\/.*$/, "").toLowerCase());
}

function scopeCheck(target, scopeEnv) {
  if (!scopeEnv || !scopeEnv.trim()) return { ok: false, code: 4, why: "SCOPE_ORIGINS unset" };
  const hosts = scopeHosts(scopeEnv);
  if (!hosts.includes(target.host.toLowerCase())) {
    return { ok: false, code: 3, why: `target host ${target.host} not in SCOPE_ORIGINS` };
  }
  return { ok: true, code: 0, why: "" };
}

function makeKey() {
  return crypto.randomBytes(16).toString("base64");
}

function originFor(variant, target) {
  const o = target.origin;
  switch (variant) {
    case "baseline": return o;
    case "none": return null;
    case "hostile": return "https://evil.example";
    case "null": return "null";
    case "prefix-bypass": return o + ".evil.example";
    case "suffix-bypass": {
      const parts = target.host.split(".");
      const registrable = parts.slice(-2).join(".");
      return "https://evil" + registrable;
    }
    case "scheme-downgrade": return o.replace("https://", "http://");
    default: return o;
  }
}

function buildUpgradeRequest(target, variant, opts) {
  const lines = [
    `GET ${target.path} HTTP/1.1`,
    `Host: ${target.host}`,
    "Upgrade: websocket",
    "Connection: Upgrade",
    `Sec-WebSocket-Key: ${makeKey()}`,
    "Sec-WebSocket-Version: 13",
  ];
  const origin = originFor(variant, target);
  if (origin !== null) lines.push(`Origin: ${origin}`);
  if (opts.cookie) lines.push(`Cookie: ${opts.cookie}`);
  for (const h of opts.headers || []) lines.push(h);
  return lines.join("\r\n") + "\r\n\r\n";
}

function parseHandshakeResponse(buf) {
  const s = buf.toString("latin1");
  const end = s.indexOf("\r\n\r\n");
  if (end < 0) return null;
  const head = s.slice(0, end);
  const lines = head.split("\r\n");
  const sm = /^HTTP\/1\.[01]\s+(\d{3})(?:\s+(.*))?$/.exec(lines[0]);
  if (!sm) return null;
  const headers = {};
  for (const line of lines.slice(1)) {
    const i = line.indexOf(":");
    if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  return {
    status: parseInt(sm[1], 10),
    reason: (sm[2] || "").trim(),
    headers,
    upgraded: sm[1] === "101",
    rest: buf.slice(Buffer.byteLength(s.slice(0, end + 4))),
  };
}

// client->server text frames MUST be masked (RFC 6455); servers mask nothing
function encodeClientTextFrame(text) {
  const payload = Buffer.from(text, "utf8");
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, 0x80 | payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.from([0x81, 0x80 | 126, payload.length >> 8, payload.length & 0xff]);
  } else {
    header = Buffer.from([0x81, 0x80 | 127]);
    const ext = Buffer.alloc(8);
    ext.writeBigUInt64BE(BigInt(payload.length));
    header = Buffer.concat([header, ext]);
  }
  const masked = Buffer.alloc(payload.length);
  for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

// minimal server-frame reader: returns {frames: [{opcode, text}], consumed}
function parseServerFrames(buf) {
  const frames = [];
  let off = 0;
  while (off + 2 <= buf.length) {
    const b0 = buf[off], b1 = buf[off + 1];
    const opcode = b0 & 0x0f;
    let len = b1 & 0x7f;
    let pos = off + 2;
    if (len === 126) {
      if (off + 4 > buf.length) break;
      len = buf.readUInt16BE(off + 2); pos = off + 4;
    } else if (len === 127) {
      if (off + 10 > buf.length) break;
      len = Number(buf.readBigUInt64BE(off + 2)); pos = off + 10;
    }
    if (pos + len > buf.length) break;
    frames.push({ opcode, text: buf.slice(pos, pos + len).toString("utf8") });
    off = pos + len;
  }
  return { frames, consumed: off };
}

function probeVariant(target, variant, opts) {
  return new Promise((resolve) => {
    const reqText = buildUpgradeRequest(target, variant, opts);
    const result = { variant, origin: originFor(variant, target), sent_headers: reqText.split("\r\n").slice(0, -2) };
    const onFail = (err) => { result.error = String(err && err.message || err); resolve(result); };
    let sock;
    try {
      sock = target.secure
        ? tls.connect({ host: target.host, port: target.port, servername: target.host, rejectUnauthorized: false })
        : net.connect({ host: target.host, port: target.port });
    } catch (e) { return onFail(e); }
    sock.setTimeout(Math.max(opts.waitMs + 2000, 8000));
    let buf = Buffer.alloc(0);
    let parsed = null;
    let frames = [];
    const finish = () => {
      try { sock.destroy(); } catch (_) { /* already gone */ }
      result.status = parsed ? parsed.status : null;
      result.reason = parsed ? parsed.reason : null;
      result.server = parsed && parsed.headers ? (parsed.headers.server || "") : "";
      result.upgraded = !!(parsed && parsed.upgraded);
      result.verdict = parsed && parsed.upgraded
        ? (variant === "baseline" ? "upgrade-ok (expected)" : "CANDIDATE — foreign origin accepted")
        : (parsed ? "rejected (" + parsed.status + ")" : "no-response");
      result.frames_received = frames.length;
      if (frames.length) result.frame_previews = frames.slice(0, 5).map(f => f.text.slice(0, 300));
      resolve(result);
    };
    sock.on("error", onFail);
    sock.on("timeout", finish);
    sock.on("connect", () => sock.write(reqText));
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      if (!parsed) {
        parsed = parseHandshakeResponse(buf);
        if (!parsed) return;
        buf = parsed.rest || Buffer.alloc(0);
        if (parsed.upgraded && opts.message) {
          sock.write(encodeClientTextFrame(opts.message));
        }
        setTimeout(finish, opts.waitMs).unref();
        return;
      }
      const p = parseServerFrames(buf);
      frames = frames.concat(p.frames);
      buf = buf.slice(p.consumed);
    });
  });
}

async function run(targetUrl, outdir, opts) {
  const target = parseWsUrl(targetUrl);
  if (!target) { console.error("bad target url: %s", targetUrl); return 2; }
  const gate = scopeCheck(target, process.env.SCOPE_ORIGINS || "");
  if (!gate.ok) {
    console.error("scope gate: %s (exit %d)", gate.why, gate.code);
    return gate.code;
  }
  const variants = (opts.variants && opts.variants.length) ? opts.variants : ORIGIN_VARIANTS;
  const results = [];
  for (const v of variants) {
    process.stderr.write(`probing ${v} ...\n`);
    results.push(await probeVariant(target, v, opts));
    await new Promise(r => setTimeout(r, 500));
  }
  fs.mkdirSync(outdir, { recursive: true });
  const jsonPath = path.join(outdir, "ws_probe.json");
  const tsvPath = path.join(outdir, "ws_probe.tsv");
  fs.writeFileSync(jsonPath, JSON.stringify({ target: targetUrl, cookie_attached: !!opts.cookie, results }, null, 1));
  fs.writeFileSync(tsvPath, "variant\torigin\tstatus\tverdict\tframes\n" +
    results.map(r => [r.variant, r.origin === null ? "(none)" : r.origin, r.status, r.verdict, r.frames_received].join("\t")).join("\n") + "\n");
  for (const r of results) console.log(`${r.variant}\t${r.status}\t${r.verdict}\tframes=${r.frames_received}`);
  console.log(`json: ${jsonPath}\ntsv: ${tsvPath}`);
  console.log("NOTE: a foreign-origin 101 is a CANDIDATE — confirm with ws_frame_analyzer.py before reporting");
  return 0;
}

function selftest() {
  const t = parseWsUrl("wss://api.example.com/socket?v=2");
  if (!t || !t.secure || t.host !== "api.example.com" || t.port !== 443 || t.path !== "/socket?v=2") throw new Error("parseWsUrl wss");
  const t2 = parseWsUrl("ws://127.0.0.1:8080/ws");
  if (t2.secure || t2.port !== 8080) throw new Error("parseWsUrl ws");

  const g1 = scopeCheck({ host: "api.example.com" }, "");
  if (g1.code !== 4) throw new Error("scope unset must exit 4");
  const g2 = scopeCheck({ host: "api.example.com" }, "https://other.example.com");
  if (g2.code !== 3) throw new Error("out of scope must exit 3");
  const g3 = scopeCheck({ host: "api.example.com" }, "https://api.example.com,https://app.example.com");
  if (!g3.ok) throw new Error("in-scope host must pass");

  const key = makeKey();
  if (!/^[A-Za-z0-9+/]{22}==$/.test(key)) throw new Error("Sec-WebSocket-Key shape");

  const req = buildUpgradeRequest(t, "hostile", { cookie: "session=abc123", headers: ["X-Test: 1"] });
  for (const must of ["GET /socket?v=2 HTTP/1.1", "Host: api.example.com", "Upgrade: websocket",
    "Connection: Upgrade", "Sec-WebSocket-Key: ", "Sec-WebSocket-Version: 13",
    "Origin: https://evil.example", "Cookie: session=abc123", "X-Test: 1"]) {
    if (!req.includes(must)) throw new Error("upgrade request missing: " + must);
  }
  if (buildUpgradeRequest(t, "none", {}).includes("Origin:")) throw new Error("none variant must omit Origin");
  if (!buildUpgradeRequest(t, "null", {}).includes("Origin: null")) throw new Error("null variant");
  if (!buildUpgradeRequest(t, "prefix-bypass", {}).includes("Origin: https://api.example.com.evil.example")) throw new Error("prefix-bypass variant");
  if (!buildUpgradeRequest(t, "suffix-bypass", {}).includes("Origin: https://evilexample.com")) throw new Error("suffix-bypass variant");
  if (!buildUpgradeRequest(t, "scheme-downgrade", {}).includes("Origin: http://api.example.com")) throw new Error("scheme-downgrade variant");

  const ok = parseHandshakeResponse(Buffer.from(
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n", "latin1"));
  if (!ok || !ok.upgraded || ok.status !== 101) throw new Error("101 parse");
  const no = parseHandshakeResponse(Buffer.from("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "latin1"));
  if (!no || no.upgraded || no.status !== 403) throw new Error("403 parse");
  if (parseHandshakeResponse(Buffer.from("HTTP/1.1 10", "latin1")) !== null) throw new Error("partial must be null");

  const frame = encodeClientTextFrame("hello");
  // server-side view: unmask with the frame's own mask
  const len = frame[1] & 0x7f;
  const mask = frame.slice(2, 6);
  const masked = frame.slice(6, 6 + len);
  let out = Buffer.alloc(len);
  for (let i = 0; i < len; i++) out[i] = masked[i] ^ mask[i % 4];
  if (out.toString("utf8") !== "hello") throw new Error("client frame mask roundtrip");
  if ((frame[0] & 0x80) === 0) throw new Error("client frames must be masked");

  const srv = Buffer.concat([Buffer.from([0x81, 5]), Buffer.from("hello"), Buffer.from([0x81, 2]), Buffer.from("hi")]);
  const p = parseServerFrames(srv);
  if (p.frames.length !== 2 || p.frames[0].text !== "hello" || p.frames[1].text !== "hi") throw new Error("server frame parse");
  if (p.consumed !== srv.length) throw new Error("server frame consumed");

  const trunc = parseServerFrames(Buffer.from([0x81, 10, 0x68, 0x69])); // claims 10 bytes, has 2
  if (trunc.frames.length !== 0) throw new Error("truncated frame must not parse");

  console.log("selftest: OK");
  return 0;
}

function parseArgs(argv) {
  const opts = { headers: [], waitMs: 3000, variants: [] };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--cookie") opts.cookie = argv[++i];
    else if (a === "--header") opts.headers.push(argv[++i]);
    else if (a === "--message") opts.message = argv[++i];
    else if (a === "--wait-ms") opts.waitMs = parseInt(argv[++i], 10);
    else if (a === "--variants") opts.variants = argv[++i].split(",").map(s => s.trim()).filter(Boolean);
    else if (a === "--selftest") opts.selftest = true;
    else rest.push(a);
  }
  opts.rest = rest;
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
if (opts.selftest) { process.exit(selftest()); }
if (opts.rest.length < 2) {
  console.error("usage: ws_handshake_probe.js TARGET_URL OUTDIR [--cookie ...] [--header ...] [--message ...] [--wait-ms ms] [--variants a,b] [--selftest]");
  process.exit(2);
}
run(opts.rest[0], opts.rest[1], opts).then(code => process.exit(code)).catch(e => { console.error(e); process.exit(1); });
