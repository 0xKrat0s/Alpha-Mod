// ARTEX Traffic Capture — background service worker.
//
// Captures the network activity of one tab through the chrome.debugger API
// (Network domain) and pushes text request/response pairs to the ARTEX
// ingest endpoint in batches. State lives in chrome.storage.session so the
// popup and the (short-lived) service worker share one view; the queue is
// deliberately in-memory — a browser restart drops unsent entries, which is
// the acceptable failure mode for a manual capture session.

importScripts("capture_toggles.js");

const FLUSH_AT = 10; // entries per batch
// JavaScript string length, in UTF-16 code units, not bytes. The server
// ingest cap is 256 KiB of bytes and remains the backstop.
const MAX_BODY = 256 * 1024;
const MAX_TRACKED = 500; // unfinished requests kept in memory
// Queue cap and drop-log rate limit come from CaptureToggles (MAX_QUEUE,
// DROP_LOG_INTERVAL_MS): while the server is down the queue keeps the
// NEWEST 200 entries, drops the OLDEST ones, counts each drop in
// session.dropped and shows REC! on the badge — the policy is reported,
// never silent.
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

async function saveState() {
  await chrome.storage.session.set({
    capturing: session.capturing,
    tabId: session.tabId,
    ingested: session.ingested,
    failed: session.failed,
    dropped: session.dropped,
    lastError: session.lastError,
    queued: session.queue.length,
  });
}

async function getConfig() {
  const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);
  return { serverUrl: serverUrl.replace(/\/+$/, ""), token };
}

// Popup capture toggles (skip-images, per-origin disable), persisted in
// chrome.storage.sync so they follow the operator's profile. Re-read on
// every use: popup changes apply to a running capture without a restart.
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
// as an ERR badge and lastError. Throttled because MV3 wakes this worker
// often; a successful later flush also clears the flag.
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
  }
  updateBadge();
  await saveState();
}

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
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  await chrome.debugger.sendCommand({ tabId: tab.id }, "Network.enable", {});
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

function truncate(s) {
  if (s.length <= MAX_BODY) return s;
  return s.slice(0, MAX_BODY) + "\n... [truncated by extension]";
}

async function queueExchange(info, response) {
  const toggles = await getToggles();
  const respHeaders = {};
  // CDP hands back response.headers as a plain object (dict), not an array of
  // {name,value} records; iterating it with for...of throws "object is not
  // iterable" and no exchange is ever queued. Accept both shapes.
  const rawHeaders = response.headers || {};
  if (Array.isArray(rawHeaders)) {
    for (const h of rawHeaders) {
      if (h && h.name != null) respHeaders[String(h.name).toLowerCase()] = h.value;
    }
  } else {
    for (const [k, v] of Object.entries(rawHeaders)) respHeaders[String(k).toLowerCase()] = v;
  }
  const mime = respHeaders["content-type"] || "";

  let reqBody = info.postData || "";
  let respBody = "";
  if (!CaptureToggles.shouldSkipBody(mime, toggles.skipImages)) {
    try {
      const body = await chrome.debugger.sendCommand(
        { tabId: session.tabId },
        "Network.getResponseBody",
        { requestId: info.requestId }
      );
      if (body && !body.base64Encoded) {
        respBody = truncate(body.body || "");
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
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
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
    session.queue = batch.concat(session.queue);
    const { queue: capped, dropped } = CaptureToggles.applyQueueCap(session.queue, CaptureToggles.MAX_QUEUE);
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

function trackRequest(params) {
  const postData = truncate(params.request.postData || "");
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
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
  if (method === "Network.requestWillBeSent") {
    // Per-origin disable: gate BEFORE tracking, so a request on a disabled
    // origin never produces a queued exchange.
    getToggles()
      .then((toggles) => {
        if (CaptureToggles.isOriginDisabled(params.request.url, toggles.disabledOrigins)) return;
        trackRequest(params);
      })
      .catch(() => trackRequest(params)); // toggle storage unavailable: fail open
    return;
  }
  if (method === "Network.responseReceived") {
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

// Startup fail-fast probe (throttled inside pingIngest; MV3 wakes this
// worker often).
pingIngest().catch(() => {});
