// Background worker. While you are signed in it keeps one quiet connection
// open to the vault, so it hears about an agent's fill request at once.
//
// - A request you still have to answer: the jaword icon gets a number.
// - A request the vault says needs no answer (the agent has the autofill
//   permission, or you ticked "always allow", or you approved the same
//   sign-in a moment ago): it is filled straight away into an open tab on
//   the site the agent named, front or background, provided jaword may
//   reach that site. Otherwise it waits for your click like any other.
if (typeof importScripts === "function") importScripts("shared.js");

const ALARM = "jaword-poll";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const tried = new Set();   // requests already attempted, so a miss is not retried in a loop
let running = false;

// Which tab should this go into? The agent's page is often not the one in
// front of you, so look at every tab on the named site: the front one first,
// then the most recently used. A tab qualifies only if its page actually
// has the boxes this item fills. Nothing secret is fetched while looking.
async function findTab(f) {
  const seen = new Set(), tabs = [];
  const add = (t) => { if (t && t.id != null && !seen.has(t.id) && t.url && t.url.startsWith("https://") && J.covers(f.site, J.hostOf(t.url))) { seen.add(t.id); tabs.push(t); } };
  try { (await chrome.tabs.query({ active: true, lastFocusedWindow: true })).forEach(add); } catch (_) { /* no window */ }
  try {
    // Tabs on other sites, and tabs jaword may not reach, are not returned at all.
    const others = await chrome.tabs.query({ url: [`https://${f.site}/*`, `https://*.${f.site}/*`] });
    others.sort((a, b) => (b.active - a.active) || ((b.lastAccessed || 0) - (a.lastAccessed || 0))).forEach(add);
  } catch (_) { /* pattern not allowed */ }
  if (!tabs.length) return { tab: null, reachable: false };
  const kind = J.FILLABLE[f.kind] || "login";
  for (const tab of tabs) {
    const page = await J.probe(tab.id);
    if (!page) continue;
    if (kind === "login" ? (page.user || page.pass) : kind === "card" ? page.card : true) return { tab, reachable: true };
  }
  return { tab: null, reachable: true };
}

// Returns "filled", "failed" (reached the site, found no boxes) or "wait" (cannot reach a page on that site; ask the owner).
async function tryAuto(f) {
  const { tab, reachable } = await findTab(f);
  if (!reachable) return "wait";
  if (!tab) {
    await J.api("POST", "/v1/fill/resolve", { id: f.id, outcome: "failed", detail: "no matching fields on any open " + f.site + " page" });
    return "failed";
  }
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
