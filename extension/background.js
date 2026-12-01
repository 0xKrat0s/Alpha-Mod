// ARTEX Traffic Capture — background service worker.
//
// Captures the network activity of one tab through the chrome.debugger API
// (Network domain) and pushes text request/response pairs to the ARTEX
// ingest endpoint in batches. State lives in chrome.storage.session so the
// popup and the (short-lived) MV3 service worker share one view — and the
// worker RESUMES from it on restart: chrome can suspend this worker at any
// time (~30 s idle); without the restore path below, every event after the
// suspend was silently dropped while the badge still said REC. The queue is
// persisted alongside (size-guarded) so pending batches survive suspension;
// a browser restart still drops them, which is the acceptable failure mode
// for a manual capture session.
//
// Capture policy (capture_toggles.js, popup-configured): image/binary bodies
// are skipped unless the operator opts in, per-origin disables are checked
// before the debugger attaches and again per request, a dead ingest server
// drops the OLDEST queued entries past a cap (counted, logged, badge REC!)
// and a throttled startup HEAD ping fails fast to an ERR badge.

importScripts("capture_utils.js"); // pure helpers, no chrome.* — see capture_utils.js
importScripts("capture_toggles.js"); // pure toggle/queue-policy helpers — see capture_toggles.js

const FLUSH_AT = 10; // entries per batch
const MAX_TRACKED = 500; // unfinished requests kept in memory
// storage.session quota is ~10 MB; only persist the queue well under it so
// saveState can never blow the quota for a large capture session.
const MAX_PERSISTED_QUEUE_CHARS = 4 * 1024 * 1024;
const PING_THROTTLE_MS = 60 * 1000; // startup ingest ping: at most once per minute

let session = {
  capturing: false,
  tabId: null,
  queue: [], // pending ExternalExchange objects
  requests: new Map(), // debugger requestId -> partial request info
  ingested: 0,
  failed: 0,
  dropped: 0, // entries discarded by the queue cap while the server was down
  lastError: "",
};

let pingFailed = false; // startup ingest ping could not reach the server
let lastPingAt = 0;
let lastDropLogAt = 0;

// Resolved once at worker startup; event handlers await it so events that
// wake the worker are never processed against a stale default state.
const restored = restoreState();

// Fail fast at worker start: if the ingest endpoint is unreachable the user
// sees ERR immediately instead of after a full queue. Throttled because MV3
// wakes this worker often.
pingIngest().catch(() => {});

// Single badge writer for every state transition (start/stop/restore/drop/
// ping), so the icon can never contradict the session state. While capturing
// the badge is REC, or REC! once the queue cap has dropped entries; ERR when
// idle but the startup ping failed; empty otherwise.
function updateBadge() {
  const text = CaptureToggles.badgeTextFor({
    capturing: session.capturing,
    dropped: session.dropped,
    pingFailed,
  });
  chrome.action.setBadgeText({ text });
  if (text) {
    chrome.action.setBadgeBackgroundColor({ color: text === "ERR" ? "#b91c1c" : "#c2410c" });
  }
}

async function restoreState() {
  try {
    const st = await chrome.storage.session.get([
      "capturing", "tabId", "ingested", "failed", "dropped", "lastError", "queue",
    ]);
    if (!st.capturing || st.tabId == null) return;
    // Verify the debugger is still attached (the tab may be gone after the
    // worker was suspended). Network.enable on a dead target throws.
    await chrome.debugger.sendCommand({ tabId: st.tabId }, "Network.enable", {});
    session.capturing = true;
    session.tabId = st.tabId;
    session.ingested = st.ingested || 0;
    session.failed = st.failed || 0;
    session.dropped = st.dropped || 0;
    session.lastError = st.lastError || "";
    session.queue = Array.isArray(st.queue) ? st.queue : [];
    updateBadge();
  } catch (e) {
    // capture cannot resume: clear the stale state instead of ignoring events
    session.capturing = false;
    session.tabId = null;
    session.lastError = `capture did not resume after worker restart: ${e.message}`;
    updateBadge();
    await chrome.storage.session.remove(["capturing", "tabId", "queue"]);
    await saveState();
  }
}

async function saveState() {
  const data = {
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    dropped: session.dropped,
    lastError: session.lastError,
    queued: session.queue.length,
  };
  // Persist pending exchanges so a suspended worker resumes delivery; skip
  // when the queue is too large for storage.session (it stays in memory then).
  if (JSON.stringify(session.queue).length <= MAX_PERSISTED_QUEUE_CHARS) {
    data.queue = session.queue;
  }
  await chrome.storage.session.set(data);
}

async function getConfig() {
  const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);
  return { serverUrl: serverUrl.replace(/\/+$/, ""), token };
}

// Capture toggles live in chrome.storage.sync so they follow the profile and
// are re-read on EVERY use: a popup change applies to a running capture
// immediately, no restart needed.
async function getToggles() {
  const { captureToggles = {} } = await chrome.storage.sync.get("captureToggles");
  return { ...CaptureToggles.DEFAULT_TOGGLES, ...captureToggles };
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

// Fail fast: cheap HEAD probe of the ingest endpoint with the token. Any
// HTTP response means the server is reachable (405/401 included); only a
// fetch rejection — connection refused, DNS, TLS — is an outage, surfaced
// as an ERR badge and lastError. A successful later flush also clears it.
async function pingIngest() {
  const now = Date.now();
  if (now - lastPingAt < PING_THROTTLE_MS) return;
  lastPingAt = now;
  const { serverUrl, token } = await getConfig();
  if (!CaptureToggles.isConfigured(serverUrl, token)) return;
  try {
    await fetch(`${serverUrl}/api/traffic/ingest`, {
      method: "HEAD",
      headers: { Authorization: `Bearer ${token}` },
    });
    pingFailed = false;
    if (session.lastError.startsWith("ingest unreachable")) session.lastError = "";
  } catch (e) {
    pingFailed = true;
    session.lastError = `ingest unreachable at startup: ${e.message}`;
    await saveState();
  }
  updateBadge();
}

async function start() {
  if (session.capturing) return { ok: true };
  const { serverUrl, token } = await getConfig();
  if (!CaptureToggles.isConfigured(serverUrl, token)) {
    return { ok: false, error: "Set the ARTEX URL and token first." };
  }
  const tab = await getActiveTab();
  if (!tab || tab.id == null) return { ok: false, error: "No active tab." };
  // Per-origin disable: check the tab's own origin BEFORE attaching the
  // debugger, so a disabled origin never gets captured at all.
  const toggles = await getToggles();
  if (CaptureToggles.isOriginDisabled(tab.url, toggles.disabledOrigins)) {
    const origin = new URL(tab.url).origin;
    return { ok: false, error: `Capture is disabled for ${origin} (popup → capture settings).` };
  }
  try {
    await chrome.debugger.attach({ tabId: tab.id }, "1.3");
    await chrome.debugger.sendCommand({ tabId: tab.id }, "Network.enable", {});
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  session = {
    ...session,
    capturing: true,
    tabId: tab.id,
    queue: [],
    requests: new Map(),
    ingested: 0,
    failed: 0,
    dropped: 0,
    lastError: "",
  };
  updateBadge();
  await saveState();
  return { ok: true };
}

async function stop() {
  await restored;
  if (session.capturing && session.tabId != null) {
    await flush();
    try {
      await chrome.debugger.sendCommand({ tabId: session.tabId }, "Network.disable", {});
      await chrome.debugger.detach({ tabId: session.tabId });
    } catch (_) {
      // tab may already be gone; nothing to do
    }
  }
  session.capturing = false;
  session.tabId = null;
  updateBadge();
  await saveState();
  return { ok: true };
}

async function queueExchange(info, response) {
  const toggles = await getToggles();
  const respHeaders = normalizeHeaders(response.headers);
  const mime = respHeaders["content-type"] || "";

  const reqBody = truncateBody(info.postData || "");
  let respBody = "";
  if (!CaptureToggles.shouldSkipBody(mime, toggles.skipImages)) {
    try {
      const body = await chrome.debugger.sendCommand(
        { tabId: session.tabId },
        "Network.getResponseBody",
        { requestId: info.requestId }
      );
      if (body) {
        // CDP marks a body base64Encoded when it is not UTF-8-decodable —
        // that includes UTF-16 documents; decode instead of dropping.
        if (body.base64Encoded) {
          respBody = truncateBody(decodeBodyBytes(base64ToBytes(body.body || ""), mime).text);
        } else {
          respBody = truncateBody(body.body || "");
        }
      }
    } catch (_) {
      // body already discarded by the browser; capture the pair without bodies
    }
  }

  session.queue.push({
    method: info.method,
    url: info.url,
    status: response.status || 0,
    requestHeaders: info.headers || {},
    requestBody: reqBody,
    responseHeaders: respHeaders,
    responseBody: respBody,
  });
  if (session.queue.length >= FLUSH_AT) await flush();
}

async function flush() {
  if (session.queue.length === 0) return;
  const { serverUrl, token } = await getConfig();
  if (!serverUrl || !token) {
    session.lastError = "missing server URL or token";
    await saveState();
    return;
  }
  const batch = session.queue.splice(0, FLUSH_AT);
  try {
    const res = await fetch(`${serverUrl}/api/traffic/ingest`, {
      method: "POST",
      headers: { "Authorization": `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ exchanges: batch }),
    });
    if (!res.ok) {
      // 400/401/403 reject this batch forever: retrying only wedges the
      // queue behind it. Drop the batch, keep capturing, say so loudly.
      if (!isRetryableStatus(res.status)) {
        session.failed += batch.length;
        session.lastError =
          `HTTP ${res.status}: batch rejected by the server (${batch.length} entries dropped) — check the token`;
        await saveState();
        return;
      }
      throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    }
    const out = await res.json();
    session.ingested += out.ingested || 0;
    session.failed += out.failed || 0;
    session.lastError = out.failed ? `${out.failed} entries rejected by the server` : "";
    pingFailed = false; // a successful POST proves the server is back up
  } catch (e) {
    // put the batch back (oldest first); while the server stays down the
    // queue grows to the cap and then drops the OLDEST entries, counting
    // each one in session.dropped — bounded memory, and the loss is visible
    // in the badge (REC!), the popup status and a rate-limited log line.
    const { queue: capped, dropped } = CaptureToggles.applyQueueCap(
      batch.concat(session.queue),
      CaptureToggles.MAX_QUEUE
    );
    session.queue = capped;
    if (dropped > 0) {
      session.dropped += dropped;
      if (CaptureToggles.shouldLogDrop(Date.now(), lastDropLogAt)) {
        console.warn(
          `[artex-capture] ingest still failing: dropped ${dropped} oldest queued ` +
            `entr${dropped === 1 ? "y" : "ies"} (session total: ${session.dropped}); ` +
            `queue capped at ${CaptureToggles.MAX_QUEUE}`
        );
        lastDropLogAt = Date.now();
      }
    }
    session.lastError = e.message;
  }
  updateBadge();
  await saveState();
}

chrome.debugger.onEvent.addListener(async (source, method, params) => {
  await restored;
  if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
  if (method === "Network.requestWillBeSent") {
    // Per-origin disable: gate BEFORE tracking, so a request on a disabled
    // origin never produces a queued exchange. Toggle storage unavailable:
    // fail open (capture rather than silently lose traffic).
    let toggles;
    try {
      toggles = await getToggles();
    } catch (_) {
      toggles = CaptureToggles.DEFAULT_TOGGLES;
    }
    if (CaptureToggles.isOriginDisabled(params.request.url, toggles.disabledOrigins)) return;
    const postData = truncateBody(params.request.postData || "");
    if (!session.requests.has(params.requestId) && session.requests.size >= MAX_TRACKED) {
      const oldest = session.requests.keys().next().value;
      session.requests.delete(oldest);
    }
    session.requests.set(params.requestId, {
      requestId: params.requestId,
      method: params.request.method,
      url: params.request.url,
      headers: params.request.headers,
      postData,
    });
  } else if (method === "Network.responseReceived") {
    const info = session.requests.get(params.requestId);
    if (info) info.response = params.response;
  } else if (method === "Network.loadingFailed") {
    session.requests.delete(params.requestId);
  } else if (method === "Network.loadingFinished") {
    const info = session.requests.get(params.requestId);
    session.requests.delete(params.requestId);
    if (!info || !info.response) return;
    queueExchange(info, info.response).catch((e) => {
      session.lastError = e.message;
      saveState();
    });
  }
});

chrome.debugger.onDetach.addListener(async (source) => {
  if (session.capturing && source.tabId === session.tabId) {
    // DevTools opened, or the tab navigated somewhere undebaggable: stop
    // cleanly instead of silently dropping events. Auto-flush whatever the
    // queue still holds before the capture state is torn down.
    try {
      await flush();
    } catch (_) {
      // best effort — the detach itself must still be recorded
    }
    session.capturing = false;
    session.tabId = null;
    session.lastError = "debugger detached (DevTools opened?)";
    updateBadge();
    await saveState();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "getState": {
        const cfg = await getConfig();
        sendResponse({
          capturing: session.capturing,
          tabId: session.tabId,
          ingested: session.ingested,
          failed: session.failed,
          dropped: session.dropped,
          queued: session.queue.length,
          lastError: session.lastError,
          // configured means the URL *and* a token are present — a URL alone
          // can never authenticate an ingest request.
          configured: CaptureToggles.isConfigured(cfg.serverUrl, cfg.token),
        });
        return;
      }
      case "start":
        sendResponse(await start());
        return;
      case "stop":
        sendResponse(await stop());
        return;
      case "flushNow":
        await restored;
        await flush();
        sendResponse(await stateSnapshot());
        return;
      default:
        sendResponse({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async sendResponse
});

async function stateSnapshot() {
  return {
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    dropped: session.dropped,
    queued: session.queue.length,
    lastError: session.lastError,
  };
}
