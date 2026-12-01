// Background worker. While you are signed in it keeps one quiet connection
// open to the vault, so it hears about an agent's fill request at once.
//
// - A request you still have to answer: the jaword icon gets a number.
// - A request the vault says needs no answer (the agent has the autofill
//   permission, or you ticked "always allow", or you approved the same
//   sign-in a moment ago): it is filled straight away, provided the tab in
//   front of you is the site the agent named and jaword may reach that site.
//   Otherwise it waits for your click like any other.
if (typeof importScripts === "function") importScripts("shared.js");

const ALARM = "jaword-poll";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tried = new Set();   // requests already attempted, so a miss is not retried in a loop
let running = false;

// Returns "filled", "failed" (looked, found no boxes) or "wait" (cannot reach the page; ask the owner).
async function tryAuto(f) {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  // Without access to the tab its address is hidden: no way to check the site, so do nothing.
  if (!tab || !tab.url || !tab.url.startsWith("https://")) return "wait";
  if (!J.covers(f.site, J.hostOf(tab.url))) return "wait";
  const item = await J.api("GET", "/v1/secrets/get?path=" + encodeURIComponent(f.path));
  let filled;
  try { filled = await J.fillItem(tab.id, item); } catch (_) { return "wait"; }
  if (!filled.length) {
    await J.api("POST", "/v1/fill/resolve", { id: f.id, outcome: "failed", detail: "no matching fields on the page" });
    return "failed";
  }
  await J.api("POST", "/v1/fill/resolve", { id: f.id, outcome: "filled", detail: filled.join(", ") });
  return "filled";
}

async function handle(pending) {
  let waiting = 0;
  for (const f of pending) {
    let result = "wait";
    if (f.auto && !tried.has(f.id)) {
      tried.add(f.id);
      try { result = await tryAuto(f); } catch (_) { result = "wait"; }
    }
    if (result === "wait") waiting += 1;
  }
  if (tried.size > 500) tried.clear();
  chrome.action.setBadgeBackgroundColor({ color: "#ffb02e" });
  chrome.action.setBadgeText({ text: waiting ? String(waiting) : "" });
  return waiting;
}

// Browsers put an idle worker to sleep after about 30 seconds, and a waiting
// network request does not count as activity. A small extension-API call
// every 15 seconds does, so the listener stays up for as long as you are
// signed in. (Measured: without this, a request after a quiet spell waited
// for the 30-second alarm.)
let pulse = null;
const stayAwake = (on) => {
  if (on && !pulse) pulse = setInterval(() => { try { chrome.runtime.getPlatformInfo(() => void chrome.runtime.lastError); } catch (_) { /* not available */ } }, 15000);
  if (!on && pulse) { clearInterval(pulse); pulse = null; }
};

async function listen() {
  if (running) return;
  running = true;
  stayAwake(true);
  try {
    while (await J.token()) {
      let pending;
      try { pending = await J.api("GET", "/v1/fill/pending?wait=12"); }
      catch (e) {
        if (e.status === 401 || e.status === 403 || e.code === "setup") break;
        await sleep(5000);
        continue;
      }
      const waiting = await handle(pending);
      // Touching storage tells the browser this worker is still in use.
      await chrome.storage.session.set({ beat: Date.now() });
      // While something waits for your click the vault answers at once; do not spin.
      if (waiting) await sleep(2500);
    }
  } finally {
    running = false;
    stayAwake(false);
    if (!(await J.token())) chrome.action.setBadgeText({ text: "" });
  }
}

// If the browser stops the worker anyway, the alarm starts it again.
const start = () => { chrome.alarms.create(ALARM, { periodInMinutes: 0.5 }); listen(); };
chrome.runtime.onInstalled.addListener(start);
chrome.runtime.onStartup.addListener(start);
chrome.alarms.onAlarm.addListener((a) => { if (a.name === ALARM) listen(); });
chrome.runtime.onMessage.addListener((m) => { if (m && m.wake) listen(); });
