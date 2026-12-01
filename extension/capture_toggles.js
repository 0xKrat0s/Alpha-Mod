// ARTEX Traffic Capture — pure capture-toggle / queue-policy helpers.
//
// No chrome.* and no network: every function is pure so the offline test
// file (test_capture_toggles.js) can run under plain node. In the extension
// this file is importScripts()-ed into the service worker (and <script>'d
// into the popup); everything is exposed as the single global
// `CaptureToggles`. In node it is a CommonJS module. The UMD wrapper keeps
// the global surface to one name so it can never collide with
// capture_utils.js if both end up loaded together.
"use strict";

(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.CaptureToggles = api;
  }
})(typeof self !== "undefined" ? self : this, function () {
  // Popup capture toggles, persisted in chrome.storage.sync under
  // `captureToggles`. skipImages=false means the operator opted in to
  // capturing image/binary bodies; disabledOrigins lists origins (or bare
  // hosts) whose requests are never captured.
  const DEFAULT_TOGGLES = { skipImages: true, disabledOrigins: [] };

  // Queue cap while the ingest endpoint is down. Overflow drops the OLDEST
  // entries (the front of the queue) and the number dropped is reported in
  // the badge, the popup status and a rate-limited log line — never silent.
  const MAX_QUEUE = 200;

  // Rate limit for per-drop-event log lines.
  const DROP_LOG_INTERVAL_MS = 30 * 1000;

  // Binary-ish MIME prefixes skipped when skipImages is on (the default).
  const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];

  // Body capture policy for a response MIME type under the skipImages toggle.
  // skipImages === false captures everything; anything else (true/undefined)
  // keeps the historical behaviour of dropping binary bodies.
  function shouldSkipBody(mimeType, skipImages) {
    if (skipImages === false) return false;
    const mt = (mimeType || "").toLowerCase();
    return SKIP_MIME.some((p) => mt.startsWith(p));
  }

  // Popup textarea content (one origin per line, commas tolerated) -> clean
  // array: trimmed, trailing slashes stripped, empties and duplicates
  // removed (case-insensitive; first spelling wins).
  function parseOriginList(text) {
    if (!text || typeof text !== "string") return [];
    const seen = new Set();
    const out = [];
    for (const part of text.split(/[\n,]/)) {
      const v = part.trim().replace(/\/+$/, "");
      if (!v || seen.has(v.toLowerCase())) continue;
      seen.add(v.toLowerCase());
      out.push(v);
    }
    return out;
  }

  // True when the request URL is on the per-origin disable list.
  // Entries WITH a scheme match protocol + host:port exactly; bare-host
  // entries (app.example.com, localhost:8080) match any scheme on the same
  // host:port. Unparsable request URLs are never disabled; malformed list
  // entries are ignored (never over-block). Non-http(s) request schemes
  // (chrome-extension://, data:) are never disabled.
  function isOriginDisabled(url, disabledOrigins) {
    if (!Array.isArray(disabledOrigins) || disabledOrigins.length === 0) return false;
    let u;
    try {
      u = new URL(url);
    } catch (_) {
      return false;
    }
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    for (const entry of disabledOrigins) {
      if (typeof entry !== "string" || !entry.trim()) continue;
      const raw = entry.trim();
      const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw);
      let e;
      try {
        e = new URL(hasScheme ? raw : "http://" + raw);
      } catch (_) {
        continue;
      }
      if (hasScheme) {
        if (e.protocol === u.protocol && e.host === u.host) return true;
      } else if (e.host === u.host) {
        return true;
      }
    }
    return false;
  }

  // Queue-overflow policy: keep at most `max` NEWEST entries, drop the
  // OLDEST (front of the queue) and report how many went away. Under the
  // cap the queue is passed through untouched (same reference, dropped 0).
  function applyQueueCap(queue, max) {
    if (!Array.isArray(queue) || queue.length <= max) return { queue, dropped: 0 };
    const dropped = queue.length - max;
    return { queue: queue.slice(dropped), dropped };
  }

  // Rate limiter for drop log lines: always log the first event, then at
  // most one line per interval. lastLogMs == null or 0 (the "never logged"
  // sentinel) logs immediately; anything else — including a timestamp from
  // before a clock reset (negative after subtraction) — is compared
  // directly against the interval.
  function shouldLogDrop(nowMs, lastLogMs, intervalMs) {
    const interval = typeof intervalMs === "number" ? intervalMs : DROP_LOG_INTERVAL_MS;
    if (lastLogMs == null || lastLogMs === 0) return true;
    return nowMs - lastLogMs >= interval;
  }

  // The `configured` state requires BOTH the server URL and a token — a URL
  // alone can never authenticate an ingest request.
  function isConfigured(serverUrl, token) {
    return Boolean(
      typeof serverUrl === "string" &&
        serverUrl.trim() &&
        typeof token === "string" &&
        token.trim()
    );
  }

  // Badge policy: while capturing, REC (REC! once entries have been dropped
  // by the queue cap); otherwise ERR when the startup ingest ping failed;
  // empty when idle and healthy.
  function badgeTextFor(state) {
    const s = state || {};
    if (s.capturing) return s.dropped > 0 ? "REC!" : "REC";
    if (s.pingFailed) return "ERR";
    return "";
  }

  return {
    DEFAULT_TOGGLES,
    MAX_QUEUE,
    DROP_LOG_INTERVAL_MS,
    SKIP_MIME,
    shouldSkipBody,
    parseOriginList,
    isOriginDisabled,
    applyQueueCap,
    shouldLogDrop,
    isConfigured,
    badgeTextFor,
  };
});
