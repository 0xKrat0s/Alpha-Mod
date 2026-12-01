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

importScripts("capture_utils.js"); // pure helpers, no chrome.* — see capture_utils.js

const FLUSH_AT = 10; // entries per batch
const MAX_TRACKED = 500; // unfinished requests kept in memory
// storage.session quota is ~10 MB; only persist the queue well under it so
// saveState can never blow the quota for a large capture session.
const MAX_PERSISTED_QUEUE_CHARS = 4 * 1024 * 1024;
const SKIP_MIME = ["image/", "font/", "audio/", "video/", "application/octet-stream"];

let session = {
  capturing: false,
  tabId: null,
  queue: [], // pending ExternalExchange objects
  requests: new Map(), // debugger requestId -> partial request info
  ingested: 0,
  failed: 0,
  lastError: "",
};

// Resolved once at worker startup; event handlers await it so events that
// wake the worker are never processed against a stale default state.
const restored = restoreState();

async function restoreState() {
  try {
    const st = await chrome.storage.session.get([
      "capturing", "tabId", "ingested", "failed", "lastError", "queue",
    ]);
    if (!st.capturing || st.tabId == null) return;
    // Verify the debugger is still attached (the tab may be gone after the
    // worker was suspended). Network.enable on a dead target throws.
    await chrome.debugger.sendCommand({ tabId: st.tabId }, "Network.enable", {});
    session.capturing = true;
    session.tabId = st.tabId;
    session.ingested = st.ingested || 0;
    session.failed = st.failed || 0;
    session.lastError = st.lastError || "";
    session.queue = Array.isArray(st.queue) ? st.queue : [];
    chrome.action.setBadgeText({ text: "REC" });
    chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
  } catch (e) {
    // capture cannot resume: clear the stale state instead of ignoring events
    session.capturing = false;
    session.tabId = null;
    session.lastError = `capture did not resume after worker restart: ${e.message}`;
    chrome.action.setBadgeText({ text: "" });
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

async function getActiveTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab ? tab.id : null;
}

async function start() {
  if (session.capturing) return { ok: true };
  const { serverUrl, token } = await getConfig();
  if (!serverUrl || !token) {
    return { ok: false, error: "Set the ARTEX URL and token first." };
  }
  const tabId = await getActiveTabId();
  if (tabId == null) return { ok: false, error: "No active tab." };
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
    await chrome.debugger.sendCommand({ tabId }, "Network.enable", {});
  } catch (e) {
    return { ok: false, error: `attach failed: ${e.message}` };
  }
  session = { ...session, capturing: true, tabId, queue: [], requests: new Map(), ingested: 0, failed: 0, lastError: "" };
  chrome.action.setBadgeText({ text: "REC" });
  chrome.action.setBadgeBackgroundColor({ color: "#c2410c" });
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
  chrome.action.setBadgeText({ text: "" });
  await saveState();
  return { ok: true };
}

function skipBody(mimeType) {
  const mt = (mimeType || "").toLowerCase();
  return SKIP_MIME.some((p) => mt.startsWith(p));
}

async function queueExchange(info, response) {
  const respHeaders = normalizeHeaders(response.headers);
  const mime = respHeaders["content-type"] || "";

  const reqBody = truncateBody(info.postData || "");
  let respBody = "";
  if (!skipBody(mime)) {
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
  } catch (e) {
    // put the batch back (oldest first) but cap the queue so a dead server
    // cannot grow memory unbounded
    session.queue = batch.concat(session.queue).slice(0, 200);
    session.lastError = e.message;
  }
  await saveState();
}

chrome.debugger.onEvent.addListener(async (source, method, params) => {
  await restored;
  if (!session.capturing || !source.tabId || source.tabId !== session.tabId) return;
  if (method === "Network.requestWillBeSent") {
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

chrome.debugger.onDetach.addListener((source) => {
  if (session.capturing && source.tabId === session.tabId) {
    // DevTools opened, or the tab navigated somewhere undebaggable: stop
    // cleanly instead of silently dropping events.
    session.capturing = false;
    session.tabId = null;
    session.lastError = "debugger detached (DevTools opened?)";
    chrome.action.setBadgeText({ text: "" });
    saveState();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "getState": {
        sendResponse({
          capturing: session.capturing,
          tabId: session.tabId,
          ingested: session.ingested,
          failed: session.failed,
          queued: session.queue.length,
          lastError: session.lastError,
          configured: !!(await getConfig()).serverUrl,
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
    queued: session.queue.length,
    lastError: session.lastError,
  };
}
