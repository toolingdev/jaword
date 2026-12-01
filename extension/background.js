// Background worker. Twice a minute, while you are signed in, it asks the
// vault whether an agent is waiting for a fill:
// - shows the count on the jaword icon, so you know to click it
// - fills on its own only when your standing rule for that card covers the
//   request AND you already allowed jaword on that site AND the tab in front
//   of you is that site. Anything else waits for your click.
if (typeof importScripts === "function") importScripts("shared.js");

const ALARM = "jaword-poll";
const schedule = () => chrome.alarms.create(ALARM, { periodInMinutes: 0.5 });
chrome.runtime.onInstalled.addListener(schedule);
chrome.runtime.onStartup.addListener(schedule);

async function tryAuto(f) {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || !tab.url || !tab.url.startsWith("https://")) return false;
  if (!J.covers(f.site, J.hostOf(tab.url))) return false;
  if (!(await chrome.permissions.contains({ origins: [new URL(tab.url).origin + "/*"] }))) return false;
  const item = await J.api("GET", "/v1/secrets/get?path=" + encodeURIComponent(f.path));
  // Check the rule again here rather than trusting the flag alone.
  const rule = item.meta && item.meta.agent_fill;
  if (!rule || !J.covers(rule.site, f.site) || !f.amount_cents || f.amount_cents > rule.max_cents) return false;
  const filled = await J.fillItem(tab.id, item);
  if (!filled.length) return false;
  await J.api("POST", "/v1/fill/resolve", { id: f.id, outcome: "filled", detail: "by your rule: " + filled.join(", ") });
  return true;
}

async function poll() {
  if (!(await J.token())) return chrome.action.setBadgeText({ text: "" });
  let pending = [];
  try { pending = await J.api("GET", "/v1/fill/pending"); } catch (_) { return chrome.action.setBadgeText({ text: "" }); }
  let waiting = 0;
  for (const f of pending) {
    let done = false;
    if (f.auto) { try { done = await tryAuto(f); } catch (_) { done = false; } }
    if (!done) waiting += 1;
  }
  chrome.action.setBadgeBackgroundColor({ color: "#ffb02e" });
  chrome.action.setBadgeText({ text: waiting ? String(waiting) : "" });
}

chrome.alarms.onAlarm.addListener((a) => { if (a.name === ALARM) poll(); });
