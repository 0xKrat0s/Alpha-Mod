const $ = (id) => document.getElementById(id);

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  if (!st) return;
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  let counts = `ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`;
  if (st.dropped) counts += ` · dropped: ${st.dropped}`;
  lines.push(counts);
  if (st.dropped) {
    lines.push(`⚠ ${st.dropped} entr${st.dropped === 1 ? "y" : "ies"} dropped (oldest first) while the server was unreachable.`);
  }
  if (st.lastError) lines.push(st.lastError);
  if (!st.configured) lines.push("⚠ ARTEX URL and token are both required (Save settings).");
  $("status").textContent = lines.join("\n");
  $("error").textContent = st.capturing ? "" : (st.lastError || "");
}

$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({
    serverUrl: $("serverUrl").value.trim(),
    token: $("token").value.trim(),
  });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
  refreshState();
});

// Capture toggles (skip-images, per-origin disable) — persisted in
// chrome.storage.sync under `captureToggles`; the background re-reads them
// on every use, so changes apply to a running capture immediately.
async function loadToggles() {
  const { captureToggles = {} } = await chrome.storage.sync.get("captureToggles");
  const t = { ...CaptureToggles.DEFAULT_TOGGLES, ...captureToggles };
  $("skipImages").checked = t.skipImages !== false;
  $("disabledOrigins").value = t.disabledOrigins.join("\n");
}

$("saveToggles").addEventListener("click", async () => {
  await chrome.storage.sync.set({
    captureToggles: {
      skipImages: $("skipImages").checked,
      disabledOrigins: CaptureToggles.parseOriginList($("disabledOrigins").value),
    },
  });
  $("saveToggles").textContent = "Saved ✓";
  setTimeout(() => ($("saveToggles").textContent = "Save capture settings"), 1200);
  refreshState();
});

$("start").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) $("error").textContent = out.error || "failed to start";
  refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

(async () => {
  const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  await loadToggles();
  refreshState();
  setInterval(refreshState, 1500);
})();
