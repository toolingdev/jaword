// Shared by the popup and the background worker: talking to the vault and
// putting an item into a tab.
//
// Where things are kept:
// - the vault's address: chrome.storage.local (not a secret)
// - the session token: chrome.storage.session, which lives in memory only and
//   is gone when the browser closes. Nothing that opens the vault is written
//   to disk, and item values are never stored at all.
const J = (() => {
  const local = chrome.storage.local, mem = chrome.storage.session;

  async function vaultUrl() { return (await local.get("vault")).vault || ""; }
  async function token() {
    const s = await mem.get(["token", "exp"]);
    if (!s.token || (s.exp && s.exp * 1000 < Date.now())) return "";
    return s.token;
  }
  async function setSession(tok, exp) { await mem.set({ token: tok, exp }); }
  async function clearSession() { await mem.remove(["token", "exp"]); }

  async function api(method, path, body, opts) {
    const base = await vaultUrl();
    if (!base) throw Object.assign(new Error("No vault address set"), { code: "setup" });
    const headers = {};
    const tok = opts && opts.anonymous ? "" : await token();
    if (tok) headers.Authorization = "Bearer " + tok;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let res;
    try {
      res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "omit", cache: "no-store" });
    } catch (_) {
      throw Object.assign(new Error("Cannot reach the vault. Check its address and that you are on the same network."), { code: "network" });
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* not JSON */ }
    if (!res.ok) {
      const err = Object.assign(new Error((data && data.message) || `The vault answered ${res.status}`), { status: res.status, code: data && data.error });
      if (res.status === 401 && tok) await clearSession();
      throw err;
    }
    return data;
  }

  const hostOf = (url) => { try { return new URL(url).hostname.toLowerCase().replace(/^www\./, ""); } catch (_) { return ""; } };
  // True when `host` is `site` or one of its subdomains.
  const covers = (site, host) => !!site && !!host && (host === site || host.endsWith("." + site));
  const usd = (cents) => (cents < 0 ? "-" : "") + "$" + Math.floor(Math.abs(cents) / 100).toLocaleString("en-US") + "." + String(Math.abs(cents) % 100).padStart(2, "0");

  const FILLABLE = { password: "login", api_key: "login", card: "card", gift_card: "card", identity: "person" };
  function summary(s) {
    const m = s.meta || {};
    if (s.kind === "card" && m.card) return `${m.card.brand || "Card"} ending ${m.card.last4 || ""}`;
    if (s.kind === "gift_card" && m.gift) return [m.gift.merchant, m.gift.last4 && "ending " + m.gift.last4, s.balance_cents != null && usd(s.balance_cents) + " left"].filter(Boolean).join(", ");
    if (s.kind === "identity" && m.person) return [m.person.full_name, m.person.line1 || m.person.city].filter(Boolean).join(", ");
    return m.username || "";
  }
  const titleOf = (s) => (s.meta && s.meta.title) || s.path.split("/").pop().replace(/[-_]+/g, " ");

  // The item's details plus its sealed value, shaped for fill.js.
  function fillData(item, value) {
    const m = item.meta || {};
    if (item.kind === "card" || item.kind === "gift_card") {
      let v = {};
      try { v = JSON.parse(value) || {}; } catch (_) { v = { number: value }; }
      const info = (item.kind === "card" ? m.card : m.gift) || {};
      return { kind: "card", number: v.number || "", cvv: v.cvv || "", pin: v.pin || "", exp_month: info.exp_month || 0, exp_year: info.exp_year || 0, holder: info.holder || "", zip: info.zip || "" };
    }
    if (item.kind === "identity") return Object.assign({ kind: "person" }, m.person || {});
    return { kind: "login", username: m.username || "", password: value };
  }

  // Put data into every frame of the tab the extension may touch. Frames it
  // may not touch are skipped; the caller can ask for access and try again.
  async function inject(tabId, data) {
    const run = async (target) => {
      await chrome.scripting.executeScript({ target, files: ["fill.js"] });
      return chrome.scripting.executeScript({ target, func: (d) => window.__jaword.fill(d), args: [data] });
    };
    let results;
    try { results = await run({ tabId, allFrames: true }); }
    catch (_) { results = await run({ tabId }); }
    const filled = new Set();
    for (const r of results || []) for (const name of (r.result && r.result.filled) || []) filled.add(name);
    return [...filled];
  }
  // What the page in this tab is asking for: { user, pass, card, address }, or null
  // when the browser does not let extensions look at the page.
  async function probe(tabId) {
    try {
      await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, files: ["fill.js"] });
      const results = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, func: () => window.__jaword.scan() });
      const seen = { user: false, pass: false, card: false, address: false };
      for (const r of results || []) for (const k of Object.keys(seen)) if (r.result && r.result[k]) seen[k] = true;
      return seen;
    } catch (_) {
      try {
        await chrome.scripting.executeScript({ target: { tabId }, files: ["fill.js"] });
        const [r] = await chrome.scripting.executeScript({ target: { tabId }, func: () => window.__jaword.scan() });
        return (r && r.result) || null;
      } catch (_) { return null; }
    }
  }
  async function frameOrigins(tabId) {
    try {
      const [r] = await chrome.scripting.executeScript({ target: { tabId }, func: () => (window.__jaword ? window.__jaword.frames() : []) });
      return (r && r.result) || [];
    } catch (_) { return []; }
  }

  // Reveal an item and fill it into the tab. The value exists only inside
  // this call and in the page's form fields afterwards.
  async function fillItem(tabId, item) {
    if (!FILLABLE[item.kind]) throw new Error("This kind of item has no form to fill. Copy it instead.");
    const needsValue = item.kind !== "identity";
    const value = needsValue ? (await api("POST", "/v1/secrets/reveal", { path: item.path })).value : "";
    return inject(tabId, fillData(item, value));
  }

  return { api, vaultUrl, token, setSession, clearSession, hostOf, covers, usd, summary, titleOf, fillData, fillItem, frameOrigins, probe, FILLABLE };
})();
