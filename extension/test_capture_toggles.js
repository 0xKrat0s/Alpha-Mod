"use strict";
// Offline tests for extension/capture_toggles.js — pure functions, no
// chrome.*, no network. Run:  node test_capture_toggles.js   (a failure
// throws and exits non-zero; success prints "all N tests passed")
const assert = require("assert");
const path = require("path");
const ct = require(path.join(__dirname, "capture_toggles.js"));

let n = 0;
function t(name, fn) {
  fn();
  n++;
  console.log("ok " + n + " - " + name);
}

// ---- parseOriginList --------------------------------------------------------
t("empty/null textarea parses to an empty list", () => {
  assert.deepStrictEqual(ct.parseOriginList(""), []);
  assert.deepStrictEqual(ct.parseOriginList(null), []);
  assert.deepStrictEqual(ct.parseOriginList(undefined), []);
  assert.deepStrictEqual(ct.parseOriginList(42), []);
});

t("lines and commas both separate entries", () => {
  assert.deepStrictEqual(ct.parseOriginList("https://a.example\nhttps://b.example, https://c.example"), [
    "https://a.example",
    "https://b.example",
    "https://c.example",
  ]);
});

t("trim, trailing slashes and duplicates are normalized (case-insensitive)", () => {
  assert.deepStrictEqual(
    ct.parseOriginList("  https://App.Example.com/  \nhttps://app.example.com///\nHTTPS://APP.EXAMPLE.COM"),
    ["https://App.Example.com"]
  );
});

// ---- isOriginDisabled -------------------------------------------------------
t("origin entry with scheme disables exactly that origin", () => {
  const list = ["https://app.example.com"];
  assert.strictEqual(ct.isOriginDisabled("https://app.example.com/login", list), true);
  assert.strictEqual(ct.isOriginDisabled("https://other.example.com/login", list), false);
});

t("scheme mismatch is not disabled (https entry vs http request)", () => {
  const list = ["https://app.example.com"];
  assert.strictEqual(ct.isOriginDisabled("http://app.example.com/login", list), false);
});

t("bare-host entry matches any scheme on the same host:port", () => {
  const list = ["app.example.com"];
  assert.strictEqual(ct.isOriginDisabled("https://app.example.com/a", list), true);
  assert.strictEqual(ct.isOriginDisabled("http://app.example.com/b", list), true);
});

t("port is part of the origin: mismatch is not disabled", () => {
  const list = ["localhost:8080"];
  assert.strictEqual(ct.isOriginDisabled("http://localhost:8080/x", list), true);
  assert.strictEqual(ct.isOriginDisabled("http://localhost:9000/x", list), false);
});

t("subdomains are NOT implicitly disabled", () => {
  const list = ["https://app.example.com"];
  assert.strictEqual(ct.isOriginDisabled("https://cdn.app.example.com/x", list), false);
});

t("empty list or empty URL is never disabled", () => {
  assert.strictEqual(ct.isOriginDisabled("https://app.example.com/", []), false);
  assert.strictEqual(ct.isOriginDisabled("https://app.example.com/", undefined), false);
  assert.strictEqual(ct.isOriginDisabled("https://app.example.com/", null), false);
  assert.strictEqual(ct.isOriginDisabled("", ["https://app.example.com"]), false);
  assert.strictEqual(ct.isOriginDisabled("not a url", ["app.example.com"]), false);
});

t("non-http(s) request schemes are never disabled; malformed entries ignored", () => {
  const list = ["chrome://settings", "::not-a-url::", "https://evil.example"];
  assert.strictEqual(ct.isOriginDisabled("chrome-extension://abc/x", list), false);
  assert.strictEqual(ct.isOriginDisabled("https://evil.example/x", list), true);
});

// ---- shouldSkipBody ---------------------------------------------------------
t("binary MIME skipped by default (skipImages true/undefined)", () => {
  assert.strictEqual(ct.shouldSkipBody("image/png; charset=binary", true), true);
  assert.strictEqual(ct.shouldSkipBody("image/png", undefined), true);
  assert.strictEqual(ct.shouldSkipBody("application/octet-stream", true), true);
  assert.strictEqual(ct.shouldSkipBody("font/woff2", undefined), true);
});

t("skipImages=false opts in to capturing binary bodies", () => {
  assert.strictEqual(ct.shouldSkipBody("image/png", false), false);
  assert.strictEqual(ct.shouldSkipBody("application/octet-stream", false), false);
  assert.strictEqual(ct.shouldSkipBody("font/woff2", false), false);
});

t("text MIME types are never skipped regardless of the toggle", () => {
  assert.strictEqual(ct.shouldSkipBody("application/json", true), false);
  assert.strictEqual(ct.shouldSkipBody("text/html; charset=utf-8", false), false);
  assert.strictEqual(ct.shouldSkipBody("", true), false);
  assert.strictEqual(ct.shouldSkipBody(null, false), false);
});

// ---- applyQueueCap (drop-OLDEST policy) -------------------------------------
t("queue under the cap passes through untouched with zero dropped", () => {
  const q = [{ a: 1 }, { a: 2 }];
  const r = ct.applyQueueCap(q, 5);
  assert.strictEqual(r.queue, q);
  assert.strictEqual(r.dropped, 0);
});

t("queue over the cap drops the OLDEST entries and keeps the newest", () => {
  const q = [1, 2, 3, 4, 5];
  const r = ct.applyQueueCap(q, 3);
  assert.deepStrictEqual(r.queue, [3, 4, 5]);
  assert.strictEqual(r.dropped, 2);
});

t("queue at exactly the cap drops nothing", () => {
  const q = ["a", "b", "c"];
  const r = ct.applyQueueCap(q, 3);
  assert.deepStrictEqual(r.queue, ["a", "b", "c"]);
  assert.strictEqual(r.dropped, 0);
});

t("empty queue and non-array input are safe", () => {
  assert.deepStrictEqual(ct.applyQueueCap([], 200), { queue: [], dropped: 0 });
  const r = ct.applyQueueCap(undefined, 200);
  assert.strictEqual(r.dropped, 0);
});

// ---- shouldLogDrop (rate limiting) ------------------------------------------
t("first drop event always logs (no previous log time)", () => {
  assert.strictEqual(ct.shouldLogDrop(1000, 0), true);
  assert.strictEqual(ct.shouldLogDrop(1000, undefined), true);
  assert.strictEqual(ct.shouldLogDrop(1000, null), true);
});

t("drop event inside the interval is suppressed", () => {
  assert.strictEqual(ct.shouldLogDrop(10_000, 10_000 - 5_000), false); // 5s after, limit 30s
  assert.strictEqual(ct.shouldLogDrop(10_000, 10_000 - 29_999), false);
});

t("drop event at/after the interval logs again", () => {
  assert.strictEqual(ct.shouldLogDrop(10_000, 10_000 - 30_000), true);
  assert.strictEqual(ct.shouldLogDrop(10_000, 10_000 - 60_000), true);
});

t("custom interval respected", () => {
  assert.strictEqual(ct.shouldLogDrop(10_000, 10_000 - 1_000, 1_000), true);
  assert.strictEqual(ct.shouldLogDrop(10_000, 10_000 - 999, 1_000), false);
});

// ---- isConfigured -----------------------------------------------------------
t("configured requires BOTH server URL and token", () => {
  assert.strictEqual(ct.isConfigured("http://localhost:8787", "jwt"), true);
  assert.strictEqual(ct.isConfigured("http://localhost:8787", ""), false); // URL alone is not enough
  assert.strictEqual(ct.isConfigured("http://localhost:8787", "   "), false);
  assert.strictEqual(ct.isConfigured("", "jwt"), false);
  assert.strictEqual(ct.isConfigured(undefined, "jwt"), false);
  assert.strictEqual(ct.isConfigured(undefined, undefined), false);
});

// ---- badgeTextFor -----------------------------------------------------------
t("badge: REC while capturing, REC! once entries were dropped", () => {
  assert.strictEqual(ct.badgeTextFor({ capturing: true, dropped: 0 }), "REC");
  assert.strictEqual(ct.badgeTextFor({ capturing: true, dropped: 12 }), "REC!");
  assert.strictEqual(ct.badgeTextFor({ capturing: true, dropped: 0, pingFailed: true }), "REC");
});

t("badge: ERR when idle but the startup ping failed; empty when healthy", () => {
  assert.strictEqual(ct.badgeTextFor({ capturing: false, pingFailed: true, dropped: 3 }), "ERR");
  assert.strictEqual(ct.badgeTextFor({ capturing: false, pingFailed: false }), "");
  assert.strictEqual(ct.badgeTextFor({}), "");
  assert.strictEqual(ct.badgeTextFor(undefined), "");
});

console.log("\nall " + n + " tests passed");
