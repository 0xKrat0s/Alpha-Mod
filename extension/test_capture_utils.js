"use strict";
// Offline tests for extension/capture_utils.js — pure functions, no chrome.*,
// no network. Run:  node test_capture_utils.js   (exits non-zero on failure)
const assert = require("assert");
const path = require("path");
const cu = require(path.join(__dirname, "capture_utils.js"));

let n = 0;
function t(name, fn) {
  fn();
  n++;
  console.log("ok " + n + " - " + name);
}

// ---- truncateBody -----------------------------------------------------------
t("short strings pass through untouched", () => {
  assert.strictEqual(cu.truncateBody("hello"), "hello");
  assert.strictEqual(cu.truncateBody(""), "");
});

t("long strings get the marker at MAX_BODY", () => {
  const s = "a".repeat(cu.MAX_BODY + 10);
  const out = cu.truncateBody(s);
  assert.strictEqual(out.length, cu.MAX_BODY + cu.TRUNCATION_MARKER.length);
  assert.ok(out.endsWith(cu.TRUNCATION_MARKER));
});

t("cut never splits a surrogate pair (astral char at the boundary)", () => {
  // 'x' + 😀 (2 code units: D83D DE00) + 'y'. max=2 lands the cut between
  // the surrogate halves.
  const s = "x" + "\u{1F600}" + "y"; // x, D83D, DE00, y
  const out = cu.truncateBody(s, 2);
  const body = out.slice(0, out.length - cu.TRUNCATION_MARKER.length);
  assert.strictEqual(body, "x"); // lone D83D backed off
  assert.ok(out.endsWith(cu.TRUNCATION_MARKER));
  // the result must JSON-serialize cleanly (the server parses this)
  JSON.parse(JSON.stringify({ responseBody: out }));
});

t("max override respected", () => {
  const out = cu.truncateBody("abcdef", 3);
  assert.ok(out.startsWith("abc"));
  assert.ok(out.endsWith(cu.TRUNCATION_MARKER));
});

// ---- normalizeHeaders -------------------------------------------------------
t("dict-shaped CDP headers normalize lowercase", () => {
  const h = cu.normalizeHeaders({ "Content-Type": "application/json", "X-B": "2" });
  assert.deepStrictEqual(h, { "content-type": "application/json", "x-b": "2" });
});

t("array-shaped headers normalize too", () => {
  const h = cu.normalizeHeaders([
    { name: "Set-Cookie", value: "a=1" },
    { name: "Set-Cookie", value: "b=2" },
    null,
    { value: "no-name" },
  ]);
  // last-wins is fine for capture evidence; malformed rows are skipped
  assert.strictEqual(h["set-cookie"], "b=2");
  assert.strictEqual(Object.keys(h).length, 1);
});

t("null/undefined headers yield empty object", () => {
  assert.deepStrictEqual(cu.normalizeHeaders(null), {});
  assert.deepStrictEqual(cu.normalizeHeaders(undefined), {});
  assert.deepStrictEqual(cu.normalizeHeaders("nope"), {});
});

// ---- charsetOf ---------------------------------------------------------------
t("charset extracted from content-type", () => {
  assert.strictEqual(cu.charsetOf("text/html; charset=UTF-16"), "utf-16");
  assert.strictEqual(cu.charsetOf('application/json; charset="utf-8"'), "utf-8");
  assert.strictEqual(cu.charsetOf("application/json"), "");
});

// ---- decodeBodyBytes ---------------------------------------------------------
t("utf-8 text decodes as-is", () => {
  const bytes = Buffer.from("héllo", "utf8");
  const r = cu.decodeBodyBytes(new Uint8Array(bytes), "application/json; charset=utf-8");
  assert.strictEqual(r.text, "h\u00e9llo");
  assert.strictEqual(r.encoding, "utf-8");
});

t("UTF-16LE body with BOM decodes (previously dropped as base64)", () => {
  const text = '{"msg":"caf\u00e9"}';
  const bytes = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);
  const r = cu.decodeBodyBytes(new Uint8Array(bytes), "application/json; charset=utf-16");
  assert.strictEqual(r.text, text);
  assert.strictEqual(r.encoding, "utf-16le");
});

t("UTF-16BE body with BOM decodes", () => {
  const text = "AB";
  const bom = Buffer.from([0xfe, 0xff]);
  const be = Buffer.alloc(text.length * 2);
  for (let i = 0; i < text.length; i++) {
    be[i * 2] = text.charCodeAt(i) >> 8;
    be[i * 2 + 1] = text.charCodeAt(i) & 0xff;
  }
  const bytes = Buffer.concat([bom, be]);
  const r = cu.decodeBodyBytes(new Uint8Array(bytes), ""); // no charset: BOM decides
  assert.strictEqual(r.text, text);
});

t("utf-16 charset without BOM defaults to LE", () => {
  const bytes = Buffer.from("hi", "utf16le"); // no BOM
  const r = cu.decodeBodyBytes(new Uint8Array(bytes), "text/plain; charset=utf-16");
  assert.strictEqual(r.text, "hi");
});

t("unknown charset label falls back to utf-8 instead of throwing", () => {
  const bytes = Buffer.from("ok", "utf8");
  const r = cu.decodeBodyBytes(new Uint8Array(bytes), "text/plain; charset=klingon-8");
  assert.strictEqual(r.text, "ok");
  assert.strictEqual(r.encoding, "utf-8");
});

t("empty content-type decodes as utf-8", () => {
  const r = cu.decodeBodyBytes(new Uint8Array(Buffer.from("x")), "");
  assert.strictEqual(r.text, "x");
});

// ---- base64ToBytes -----------------------------------------------------------
t("base64 roundtrips through bytes", () => {
  const orig = Buffer.from("binary-ish \x00\x01 text", "utf8");
  const b64 = orig.toString("base64"); // what CDP body.body carries
  const bytes = cu.base64ToBytes(b64);
  assert.deepStrictEqual(Buffer.from(bytes).equals(orig), true);
});

t("empty base64 yields empty bytes", () => {
  assert.strictEqual(cu.base64ToBytes("").length, 0);
});

// ---- isRetryableStatus -------------------------------------------------------
t("network errors and 5xx retry", () => {
  assert.strictEqual(cu.isRetryableStatus(0), true);
  assert.strictEqual(cu.isRetryableStatus(500), true);
  assert.strictEqual(cu.isRetryableStatus(503), true);
});

t("408/429 retry, other 4xx drop", () => {
  assert.strictEqual(cu.isRetryableStatus(408), true);
  assert.strictEqual(cu.isRetryableStatus(429), true);
  for (const s of [400, 401, 403, 404, 409]) {
    assert.strictEqual(cu.isRetryableStatus(s), false, "status " + s);
  }
  assert.strictEqual(cu.isRetryableStatus(200), false);
});

console.log("\nall " + n + " tests passed");
