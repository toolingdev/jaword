// The popup: set up, sign in, answer agents, find an item, fill it.
// Opening the popup is what gives the extension access to the current tab
// (activeTab), so nothing runs on a page until you click the jaword icon.
const app = document.getElementById("app");
let tab = null, host = "", items = [], note = null, page = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid !== false && kid != null) el.append(kid);
  return el;
}
const show = (...kids) => app.replaceChildren(...kids.flat().filter(Boolean));
const header = (right) => h("div", { class: "top" }, h("h1", {}, "jaword"), h("span", { class: "site" }, host || ""), right);
const say = (kind, text) => { note = h("div", { class: "note " + kind, role: "status" }, text); };

async function copy(text, done) {
  try { await navigator.clipboard.writeText(text); say("ok", done); } catch (_) { say("bad", "Copy failed."); }
}
const originPattern = (origin) => origin.replace(/\/+$/, "") + "/*";
const hasAccess = (origin) => chrome.permissions.contains({ origins: [originPattern(origin)] });

// ---- first run: where is the vault ---------------------------------------
function viewSetup(current) {
  const url = h("input", { type: "url", placeholder: "https://vault.example.net", value: current || "", required: true, autofocus: true, "aria-label": "Vault address" });
  const err = h("div", {});
  show(header(),
    h("p", { class: "lead" }, "Where is your vault? Use the same address you open it at in the browser."),
    h("form", { onsubmit: (e) => {
      e.preventDefault();
      let u;
      try { u = new URL(url.value.trim()); } catch (_) { u = null; }
      if (!u || u.protocol !== "https:") { err.replaceChildren(h("div", { class: "note bad" }, "The address must start with https://")); return; }
      // Save first: the browser's permission prompt can close this popup.
      chrome.storage.local.set({ vault: u.origin });
      chrome.permissions.request({ origins: [originPattern(u.origin)] }).then(main, main);
    } }, url, err, h("div", { class: "row" }, h("button", { class: "btn primary", type: "submit" }, "Connect"))),
    h("p", {}, "The extension talks only to this address. It asks before touching any other site."));
}

function viewPermit(vault) {
  show(header(),
    h("p", { class: "lead" }, "Allow the extension to talk to your vault."),
    h("code", {}, vault),
    h("div", { class: "row" },
      h("button", { class: "btn primary", onclick: () => chrome.permissions.request({ origins: [originPattern(vault)] }).then(main, main) }, "Allow"),
      h("button", { class: "btn quiet", onclick: () => viewSetup(vault) }, "Change address")));
}

// ---- sign in ---------------------------------------------------------------
function viewLock(vault) {
  const pass = h("input", { type: "password", autocomplete: "off", placeholder: "Passphrase", required: true, autofocus: true, "aria-label": "Passphrase" });
  const err = h("div", {});
  const btn = h("button", { class: "btn primary", type: "submit" }, "Unlock");
  show(header(),
    h("p", { class: "lead" }, "Enter your vault passphrase."),
    h("form", { onsubmit: async (e) => {
      e.preventDefault(); btn.disabled = true; err.replaceChildren();
      try {
        const r = await J.api("POST", "/v1/sys/login", { credential: pass.value, scope: "fill" }, { anonymous: true });
        await J.setSession(r.token, r.expires_at);
        pass.value = "";
        // Start listening for agent requests right away.
        try { chrome.runtime.sendMessage({ wake: true }, () => void chrome.runtime.lastError); } catch (_) { /* no worker yet */ }
        main();
      } catch (ex) {
        btn.disabled = false;
        if (ex.status === 403) {
          // The vault pins which origins may call it; this extension is not on the list yet.
          err.replaceChildren(h("div", { class: "note warn" }, "The vault does not know this extension yet. Add this line to the vault's settings file and restart it:"),
            h("code", {}, "JAWORD_ALLOWED_ORIGINS=" + location.origin));
        } else {
          err.replaceChildren(h("div", { class: "note bad" }, ex.status === 401 ? "That passphrase is not right." : ex.message));
          pass.select();
        }
      }
    } }, pass, err, h("div", { class: "row" }, btn, h("button", { class: "btn quiet", type: "button", onclick: () => viewSetup(vault) }, "Change vault"))),
    h("p", {}, "You stay signed in until you close the browser, for 12 hours at most. The extension can find and fill items and save a new login; it cannot edit or delete anything."));
}

// ---- the main view ---------------------------------------------------------
const siteOf = (s) => J.hostOf((s.meta && s.meta.url) || "");
const forThisSite = (s) => !!host && !!siteOf(s) && (J.covers(siteOf(s), host) || J.covers(host, siteOf(s)));

async function doFill(item, request, remember) {
  note = null;
  try {
    const filled = await J.fillItem(tab.id, item);
    if (filled.length) {
      const what = filled.length === 1 ? "the " + filled[0] : filled.slice(0, -1).join(", ") + " and " + filled[filled.length - 1];
      // Sites that ask for the username first show the password box on the next screen.
      const more = filled.length === 1 && filled[0] === "username" && item.kind !== "identity" ? " When the page asks for the password, click jaword again." : "";
      say("ok", `Filled ${what} from ${J.titleOf(item)}.${more}`);
      if (request) await J.api("POST", "/v1/fill/resolve", { id: request.id, outcome: "filled", detail: filled.join(", "), remember: !!remember });
      // "Always allow" only works without a click if jaword may reach this site from now on.
      if (remember && request.site) chrome.permissions.request({ origins: [`https://${request.site}/*`, `https://*.${request.site}/*`] }).catch(() => {});
      return viewMain();
    }
    // Payment forms often sit in a frame from another company. Ask to reach it.
    const frames = [];
    for (const o of await J.frameOrigins(tab.id)) if (!(await hasAccess(o))) frames.push(o);
    if (frames.length && J.FILLABLE[item.kind] === "card") {
      await chrome.storage.session.set({ resume: { path: item.path, tabId: tab.id, request: request ? request.id : null } });
      return show(header(),
        h("p", { class: "lead" }, "This page keeps its payment form inside a frame from:"),
        frames.map((o) => h("code", {}, o)),
        h("p", {}, "Allow jaword to fill there? Open the popup again afterwards and it carries on."),
        h("div", { class: "row" },
          h("button", { class: "btn primary", onclick: () => chrome.permissions.request({ origins: frames.map(originPattern) }).then(main, main) }, "Allow and fill"),
          h("button", { class: "btn quiet", onclick: async () => { await chrome.storage.session.remove("resume"); main(); } }, "Cancel")));
    }
    say("warn", "No matching fields on this page. Use the copy buttons instead.");
    if (request) await J.api("POST", "/v1/fill/resolve", { id: request.id, outcome: "failed", detail: "no matching fields on the page" });
  } catch (ex) { say("bad", ex.message); }
  viewMain();
}

// What a click on Fill will do on this page, in the button itself.
function fillLabel(s) {
  const kind = J.FILLABLE[s.kind];
  if (kind === "card") return "Fill card";
  if (kind === "person") return "Fill details";
  if (!page) return "Fill";
  if (page.user && page.pass) return "Fill login";
  if (page.pass) return "Fill password";
  if (page.user) return "Fill username";
  return "Fill";
}
// One line under the header: what this page is asking for.
function pageLine() {
  if (!page) return null;
  const asks = [page.user && page.pass ? "a username and password" : page.pass ? "a password" : page.user ? "a username" : null, page.card && "card details", page.address && "an address"].filter(Boolean);
  return h("p", { class: "asks" }, asks.length ? "This page asks for " + asks.join(", ") + "." : "No sign-in or payment boxes found on this page.");
}

function itemRow(s, opts) {
  const fillable = !!J.FILLABLE[s.kind];
  const login = s.kind === "password" || s.kind === "api_key";
  // A login saved for another site needs a second, deliberate click.
  const elsewhere = login && !!siteOf(s) && !forThisSite(s);
  const fillBtn = fillable && h("button", { class: "btn small primary", title: "Fill into this page", onclick: () => {
    if (elsewhere && !fillBtn.dataset.sure) {
      fillBtn.dataset.sure = "1"; fillBtn.textContent = "Fill anyway";
      note = h("div", { class: "note warn" }, `Saved for ${siteOf(s)}, and this page is ${host || "something else"}. Click again only if you trust this page.`);
      const old = app.querySelector(".note"); if (old) old.replaceWith(note); else app.querySelector(".top").after(note);
      return;
    }
    doFill(s);
  } }, fillLabel(s));
  const reveal = async () => (await J.api("POST", "/v1/secrets/reveal", { path: s.path })).value;
  return h("li", { class: "item" },
    h("div", { class: "what" }, h("div", { class: "name" }, J.titleOf(s)), h("div", { class: "sub" }, J.summary(s) || (opts && opts.sub) || s.kind.replace("_", " "))),
    h("div", { class: "acts" },
      fillBtn,
      login && s.meta.username && h("button", { class: "btn small", title: "Copy the username", onclick: async () => { await copy(s.meta.username, "Username copied."); viewMain(); } }, "User"),
      (login || !fillable) && h("button", { class: "btn small", title: "Copy the password or value", onclick: async () => {
        try { await copy(await reveal(), "Copied. Clear your clipboard when you are done."); } catch (ex) { say("bad", ex.message); }
        viewMain();
      } }, "Copy")));
}

function askCard(f) {
  const item = items.find((s) => s.path === f.path);
  const wrongSite = !J.covers(f.site, host);
  const who = f.by.split(":")[0];
  const amount = f.amount_cents ? ` for ${J.usd(f.amount_cents)}` : "";
  const isCard = f.kind === "card" || f.kind === "gift_card";
  // A card rule needs a ceiling, so "always" is offered only when the agent stated an amount.
  const always = (!isCard || f.amount_cents) ? h("input", { type: "checkbox", id: "always-" + f.id }) : null;
  if (f.auto) {
    return h("div", { class: "ask" },
      h("div", { class: "who" }, `${who} is allowed to fill ${f.title || f.path} on ${f.site}`),
      h("p", {}, wrongSite ? `It is waiting for that page. This tab is ${host || "not a web page"}.` : "Filling it now."),
      h("div", { class: "row" }, h("button", { class: "btn small", onclick: async () => {
        try { await J.api("POST", "/v1/fill/resolve", { id: f.id, outcome: "declined", detail: "" }); say("ok", "Cancelled."); } catch (ex) { say("bad", ex.message); }
        viewMain();
      } }, "Cancel it")));
  }
  return h("div", { class: "ask" + (wrongSite ? " stop" : "") },
    h("div", { class: "who" }, `${who} wants to fill ${f.title || f.path}${f.label ? " (" + f.label + ")" : ""}${amount}`),
    h("div", { class: "where" }, "on " + f.site),
    f.note && h("div", { class: "sub" }, f.note),
    // Say why this one needs an answer, so a prompt is never a mystery.
    !wrongSite && h("p", {}, item && siteOf(item) && !J.covers(siteOf(item), f.site)
      ? `You are being asked because this login is saved for ${siteOf(item)} and this page is ${f.site}. If this is where you really sign in, approve and tick "Always allow".`
      : `You are being asked because ${who} does not have "Fill without asking" for this item.`),
    wrongSite && h("p", {}, `This tab is ${host || "not a web page"}, not ${f.site}. Open the right page, then click the jaword icon again.`),
    always && !wrongSite && h("label", { class: "check", for: "always-" + f.id }, always, `Always allow ${who} on ${f.site}` + (isCard ? ` up to ${J.usd(f.amount_cents)}` : "")),
    h("div", { class: "row" },
      h("button", { class: "btn small primary", disabled: wrongSite || !item, onclick: () => doFill(item, f, always && always.checked) }, "Approve and fill"),
      h("button", { class: "btn small", onclick: async () => {
        try { await J.api("POST", "/v1/fill/resolve", { id: f.id, outcome: "declined", detail: "" }); say("ok", "Declined."); } catch (ex) { say("bad", ex.message); }
        viewMain();
      } }, "Decline")));
}

// Filling for an agent without your click needs standing access to the page.
// Offer it once, in plain words; without it every request waits for a click.
async function accessOffer() {
  if (await chrome.permissions.contains({ origins: ["https://*/*"] })) return null;
  return h("p", { class: "asks" }, "Agents you trust can fill without your click only on sites jaword may reach. ",
    h("button", { class: "link", onclick: () => chrome.permissions.request({ origins: ["https://*/*"] }).then(main, main) }, "Allow on all sites"));
}

async function saveLogin() {
  note = null;
  let found = null;
  try {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["fill.js"] });
    const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: () => window.__jaword.read() });
    found = r && r.result;
  } catch (_) { /* a page the browser does not let extensions touch */ }
  if (!found) { say("warn", "Type the username and password into the page first, then save."); return viewMain(); }
  const name = h("input", { type: "text", value: host, required: true, autofocus: true, "aria-label": "Name" });
  const err = h("div", {});
  show(header(),
    h("p", { class: "lead" }, `Save this login${found.username ? " for " + found.username : ""}?`),
    h("form", { onsubmit: async (e) => {
      e.preventDefault();
      const slug = name.value.toLowerCase().normalize("NFKD").replace(/[^a-z0-9._-]+/g, "-").replace(/\.{2,}/g, ".").replace(/^[^a-z0-9]+|[-.]+$/g, "").slice(0, 60) || "login";
      const meta = { title: name.value.trim(), username: found.username, url: new URL(tab.url).origin, notes: "", tags: [] };
      for (const path of [slug, slug + "-2", slug + "-3"]) {
        try {
          await J.api("POST", "/v1/secrets/create", { path, kind: "password", meta, value: found.password });
          found = null; say("ok", "Saved to the vault."); return main();
        } catch (ex) { if (ex.status !== 409) { err.replaceChildren(h("div", { class: "note bad" }, ex.message)); return; } }
      }
      err.replaceChildren(h("div", { class: "note bad" }, "The vault already has items with that name. Pick another."));
    } }, h("label", {}, "Name"), name, err,
      h("div", { class: "row" }, h("button", { class: "btn primary", type: "submit" }, "Save"), h("button", { class: "btn quiet", type: "button", onclick: () => { found = null; viewMain(); } }, "Cancel"))));
}

let query = "";
const autoDone = new Set();
async function viewMain() {
  let pending = [];
  try { pending = await J.api("GET", "/v1/fill/pending"); } catch (_) { /* keep going without the queue */ }
  // A request that needs no approval is filled, not asked about. (The
  // background worker normally gets there first; this covers the times it
  // could not reach the page until you clicked the icon.)
  const ready = pending.find((f) => f.auto && !autoDone.has(f.id) && J.covers(f.site, host) && items.some((s) => s.path === f.path));
  if (ready) {
    autoDone.add(ready.id);
    return doFill(items.find((s) => s.path === ready.path), ready);
  }
  chrome.action.setBadgeText({ text: pending.length ? String(pending.length) : "" });
  const search = h("input", { type: "search", placeholder: "Search the vault", value: query, autofocus: !pending.length, "aria-label": "Search the vault" });
  const listEl = h("div", { class: "scroll" });
  const draw = () => {
    const q = query.trim().toLowerCase();
    const match = (s) => [J.titleOf(s), s.path, s.meta.username, s.meta.url, J.summary(s)].join(" ").toLowerCase().includes(q);
    if (q) {
      const hits = items.filter(match).slice(0, 30);
      return listEl.replaceChildren(hits.length ? h("ul", { class: "list" }, hits.map((s) => itemRow(s))) : h("div", { class: "empty" }, "Nothing in the vault matches."));
    }
    const here = items.filter(forThisSite);
    const cards = items.filter((s) => s.kind === "card" || s.kind === "gift_card");
    const people = items.filter((s) => s.kind === "identity");
    const shown = new Set([...here, ...cards, ...people]);
    const rest = items.filter((s) => !shown.has(s)).sort((a, b) => J.titleOf(a).localeCompare(J.titleOf(b)));
    const section = (title, list) => (list.length ? [h("h2", {}, title), h("ul", { class: "list" }, list.map((s) => itemRow(s)))] : []);
    // replaceChildren would print a stray `false`, so every part here is a node.
    listEl.replaceChildren(
      h("h2", {}, host ? "For " + host : "This page"),
      here.length ? h("ul", { class: "list" }, here.map((s) => itemRow(s))) : h("div", { class: "empty" }, "No saved login for this site."),
      ...section("Cards", cards),
      ...section("People and addresses", people),
      ...section("Everything else", rest));
  };
  search.addEventListener("input", () => { query = search.value; draw(); });
  draw();
  show(header(h("button", { class: "btn small quiet", title: "Sign out of the extension", onclick: async () => { try { await J.api("POST", "/v1/logout", {}); } catch (_) { /* already gone */ } await J.clearSession(); main(); } }, "Lock")),
    note, pageLine(),
    pending.map(askCard),
    await accessOffer(),
    search, listEl,
    h("div", { class: "row" }, h("button", { class: "btn small", onclick: saveLogin }, "Save the login on this page")));
}

// ---- start -----------------------------------------------------------------
// The browser reads this popup from disk every time it opens, but keeps
// running the background worker it loaded earlier. If the copy on disk is a
// newer version than the one running, restart the extension so both match.
// Signing in again afterwards is the price; it cannot loop, because after
// the restart the two versions are the same.
async function updateSelf() {
  try {
    const onDisk = await (await fetch(chrome.runtime.getURL("manifest.json"), { cache: "no-store" })).json();
    const running = chrome.runtime.getManifest().version;
    if (!onDisk.version || onDisk.version === running) return false;
    show(header(), h("p", { class: "lead" }, `Updating jaword from ${running} to ${onDisk.version}.`), h("p", {}, "Click the jaword icon again in a moment and sign in."));
    setTimeout(() => chrome.runtime.reload(), 1200);
    return true;
  } catch (_) { return false; }
}

async function main() {
  if (await updateSelf()) return;
  try { [tab] = await chrome.tabs.query({ active: true, currentWindow: true }); } catch (_) { tab = null; }
  host = tab && tab.url ? J.hostOf(tab.url) : "";
  const vault = await J.vaultUrl();
  if (!vault) return viewSetup();
  if (!(await hasAccess(vault))) return viewPermit(vault);
  if (!(await J.token())) return viewLock(vault);
  // Make sure the background check for agent requests is running.
  chrome.alarms.create("jaword-poll", { periodInMinutes: 0.5 });
  try { items = await J.api("GET", "/v1/secrets"); }
  catch (ex) {
    if (ex.status === 401 || ex.status === 503) return viewLock(vault);
    return show(header(), h("div", { class: "note bad" }, ex.message), h("div", { class: "row" }, h("button", { class: "btn", onclick: main }, "Try again"), h("button", { class: "btn quiet", onclick: () => viewSetup(vault) }, "Change vault")));
  }
  page = tab ? await J.probe(tab.id) : null;
  // Carry on with a fill that was waiting for access to a payment frame.
  const { resume } = await chrome.storage.session.get("resume");
  if (resume) {
    await chrome.storage.session.remove("resume");
    const item = items.find((s) => s.path === resume.path);
    if (item && tab && resume.tabId === tab.id) return doFill(item, resume.request ? { id: resume.request } : null);
  }
  viewMain();
}
main();
