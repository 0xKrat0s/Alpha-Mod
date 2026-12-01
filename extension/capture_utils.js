// ARTEX Traffic Capture — pure capture helpers.
//
// No chrome.* usage: the same functions run in the MV3 service worker (loaded
// via importScripts at the top of background.js) and in the offline node tests
// (test_capture_utils.js). Keep this file framework-free on purpose.

// JavaScript string length, in UTF-16 code units, not bytes. The server
// ingest cap is 256 KiB of bytes and truncates server-side as the backstop
// (server/traffic_ingest.go maxIngestBodySize).
const MAX_BODY = 256 * 1024;
const TRUNCATION_MARKER = "\n... [truncated by extension]";

function truncateBody(s, max = MAX_BODY) {
  if (typeof s !== "string") s = String(s ?? "");
  if (s.length <= max) return s;
  let cut = s.slice(0, max);
  // Back off one code unit when the cut lands between the halves of a
  // surrogate pair (emoji, astral-plane chars): a lone surrogate serializes
  // to an invalid JSON escape and the server would reject the batch.
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return cut + TRUNCATION_MARKER;
}

// CDP hands back response.headers as a plain object (dict), not an array of
// {name,value} records; iterating it with for...of throws "object is not
// iterable" and no exchange is ever queued. Accept both shapes, lowercase keys.
function normalizeHeaders(raw) {
  const out = {};
  if (Array.isArray(raw)) {
    for (const h of raw) {
      if (h && h.name != null) out[String(h.name).toLowerCase()] = h.value;
    }
  } else if (raw && typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) out[String(k).toLowerCase()] = v;
  }
  return out;
}

function charsetOf(contentType) {
  const m = /charset\s*=\s*"?([A-Za-z0-9_.:-]+)"?/i.exec(contentType || "");
  return m ? m[1].toLowerCase() : "";
}

// Decode response bytes to text. CDP marks a body base64Encoded when it is not
// decodable as UTF-8 text — that includes UTF-16 documents and some compressed
// or exotic-charset responses; those were previously dropped entirely. Order
// of decisions: explicit UTF-16 charset → BOM sniff (defaulting LE, the common
// wire order) → the declared charset as a TextDecoder label → UTF-8 fallback.
function decodeBodyBytes(bytes, contentType) {
  let label = charsetOf(contentType);
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    // UTF-16BE BOM: TextDecoder("utf-16be") is missing on some engines
    // (Node's default build among them), so byte-swap to LE and decode that.
    const le = new Uint8Array(bytes.length);
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      le[i] = bytes[i + 1];
      le[i + 1] = bytes[i];
    }
    return { text: new TextDecoder("utf-16le").decode(le), encoding: "utf-16be" };
  }
  if (/^utf-?16/.test(label)) {
    // BOM handled above; without one, LE is the common wire order
    label = "utf-16le";
  } else if (!label) {
    label = "utf-8";
  }
  try {
    return { text: new TextDecoder(label).decode(bytes), encoding: label };
  } catch (_) {
    // unknown charset label or invalid utf-16be in this engine: fall back
    return { text: new TextDecoder("utf-8").decode(bytes), encoding: "utf-8" };
  }
}

function base64ToBytes(b64) {
  const bin = atob(b64 || "");
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Which ingest failures are worth retrying (batch goes back to the queue) vs
// permanent (drop the batch, count it failed, keep capturing)? A dead server
// or a 5xx gets retried; a 400/401/403 will reject the same batch forever, so
// retrying only wedges the queue behind it.
function isRetryableStatus(status) {
  if (status === 0) return true; // fetch threw: network error / server down
  if (status === 408 || status === 429) return true;
  return status >= 500;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    MAX_BODY,
    TRUNCATION_MARKER,
    truncateBody,
    normalizeHeaders,
    charsetOf,
    decodeBodyBytes,
    base64ToBytes,
    isRetryableStatus,
  };
}
