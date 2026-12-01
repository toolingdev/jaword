// Runs inside the page (in the extension's isolated world, not the page's own
// JavaScript). Finds form fields and fills them. Nothing here talks to the
// network or keeps the values: they arrive as an argument and go into inputs.
(() => {
  if (window.__jaword) return;

  // Every input, select and textarea, including those inside open shadow roots.
  function controls(root, out) {
    out = out || [];
    for (const el of root.querySelectorAll("*")) {
      if (el.matches("input, select, textarea")) out.push(el);
      if (el.shadowRoot) controls(el.shadowRoot, out);
    }
    return out;
  }

  function usable(el) {
    if (el.disabled || el.readOnly) return false;
    if (el.tagName === "INPUT" && ["hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset", "range", "color"].includes(el.type)) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== "hidden" && cs.display !== "none";
  }

  const labelText = (el) => {
    let t = "";
    try { for (const l of el.labels || []) t += " " + l.textContent; } catch (_) { /* no labels */ }
    const by = el.getAttribute("aria-labelledby");
    if (by) for (const id of by.split(/\s+/)) { const n = el.getRootNode().getElementById && el.getRootNode().getElementById(id); if (n) t += " " + n.textContent; }
    return t;
  };
  // Everything a site uses to say what a field is, in one lowercase string.
  const hint = (el) => [el.getAttribute("autocomplete"), el.name, el.id, el.placeholder, el.getAttribute("aria-label"), el.getAttribute("data-testid"), labelText(el)]
    .filter(Boolean).join(" ").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/[_\-]+/g, " ").replace(/\s+/g, " ");
  const ac = (el) => (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);

  // Set a value the way typing would, so frameworks that track their own state notice.
  function setText(el, value) {
    const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
    el.focus({ preventScroll: true });
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.blur();
  }
  // Pick the option whose value or text matches any of the candidates.
  function setSelect(el, candidates) {
    const want = candidates.map((c) => String(c).toLowerCase());
    for (const o of el.options) {
      const v = o.value.trim().toLowerCase(), t = o.textContent.trim().toLowerCase();
      if (want.includes(v) || want.includes(t)) {
        el.value = o.value;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      }
    }
    return false;
  }
  // Show on the page which boxes were just filled: a green outline for a moment.
  function flash(el) {
    const before = el.style.outline, offset = el.style.outlineOffset;
    el.style.outline = "2px solid #35d07f";
    el.style.outlineOffset = "1px";
    setTimeout(() => { el.style.outline = before; el.style.outlineOffset = offset; }, 1800);
  }
  function put(el, value, candidates) {
    if (el.tagName === "SELECT") { if (!setSelect(el, candidates || [value])) return false; flash(el); return true; }
    setText(el, value);
    flash(el);
    return true;
  }

  const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
  const p2 = (n) => String(n).padStart(2, "0");

  // rules: [name, value, autocomplete tokens, regex over the hint, select candidates]
  // The first usable, still-untouched field that matches each rule gets the value.
  function apply(rules, fields) {
    const filled = [], used = new Set();
    for (const [name, value, tokens, re, candidates, guard] of rules) {
      if (value === undefined || value === null || value === "") continue;
      const el = fields.find((f) => !used.has(f) && (!guard || guard(f)) && (tokens.some((t) => ac(f).includes(t)) || (re && re.test(hint(f)))));
      if (el && put(el, value, candidates)) { used.add(el); filled.push(name); }
    }
    return filled;
  }

  // The sign-in boxes on this page: a password box, a username box, both or neither.
  function loginFields(fields) {
    const pw = fields.find((f) => f.type === "password" && !ac(f).includes("new-password")) || fields.find((f) => f.type === "password") || null;
    const texty = (f) => f.tagName === "INPUT" && ["text", "email", "tel", ""].includes(f.type || "");
    let user = null;
    if (pw) {
      // The closest text field before the password box, preferring the same form.
      const before = fields.slice(0, fields.indexOf(pw)).filter(texty);
      user = before.filter((f) => f.form && f.form === pw.form).pop() || before.pop() || null;
    } else {
      user = fields.find((f) => texty(f) && (ac(f).includes("username") || ac(f).includes("email") || /user|e ?mail|login|account ?(name|id)|member ?id/.test(hint(f)))) || null;
    }
    return { user, pw };
  }
  function fillLogin(d, fields) {
    const filled = [];
    const { user, pw } = loginFields(fields);
    if (user && d.username) { put(user, d.username); filled.push("username"); }
    if (pw && d.password) { put(pw, d.password); filled.push("password"); }
    return filled;
  }

  function fillCard(d, fields) {
    const mm = d.exp_month ? p2(d.exp_month) : "", yyyy = d.exp_year ? String(d.exp_year) : "", yy = yyyy.slice(-2);
    // One box for the whole date: follow the format the site shows.
    const expBox = (f) => {
      const ph = (f.placeholder || "").toLowerCase();
      if (/y{4}/.test(ph) || Number(f.maxLength) >= 7) return ph.includes("/") || !ph ? `${mm}/${yyyy}` : `${mm}${yyyy}`;
      return ph && !/[\/\- ]/.test(ph) ? `${mm}${yy}` : `${mm}/${yy}`;
    };
    const notDate = (f) => !/exp|valid|month|year|\bmm\b|\byy|cvv|cvc|csc|security|verification|\bpin\b/.test(hint(f));
    // A single box that takes month and year together is handled further down.
    const split = (f) => f.tagName === "SELECT" || !/mm ?\/ ?y|month ?\/ ?year|mmyy/.test(hint(f));
    const rules = [
      ["number", d.number, ["cc-number"], /(card|cc|gift|account).{0,14}(number|num\b|no\b|#)|cardnumber|ccnum|\bpan\b/, null, notDate],
      ["expiry month", mm, ["cc-exp-month"], /exp.{0,14}(month|\bmm\b)|\bmonth\b|\bmm\b/, mm ? [mm, String(Number(mm)), MONTHS[Number(mm) - 1], MONTHS[Number(mm) - 1].slice(0, 3), `${mm} - ${MONTHS[Number(mm) - 1]}`] : null,
        split],
      ["expiry year", yyyy, ["cc-exp-year"], /exp.{0,14}(year|\byy(yy)?\b)|\byear\b|\byy(yy)?\b/, [yyyy, yy],
        split],
      ["security code", d.cvv, ["cc-csc"], /cvv|cvc|csc|\bcid\b|security ?code|card ?code|verification (code|value|number)/],
      ["PIN", d.pin, [], /\bpin\b|access ?code/],
      ["name on card", d.holder, ["cc-name"], /name ?on ?card|card ?holder|cc ?name|cardholder/],
      ["ZIP", d.zip, ["postal-code"], /\bzip|postal|post ?code/],
    ];
    // A year box that wants two digits.
    const filled = [], used = new Set();
    for (const [name, value, tokens, re, candidates, guard] of rules) {
      if (!value) continue;
      const el = fields.find((f) => !used.has(f) && (!guard || guard(f)) && (tokens.some((t) => ac(f).includes(t)) || re.test(hint(f))));
      if (!el) continue;
      let v = value;
      if (name === "expiry year" && el.tagName !== "SELECT" && (Number(el.maxLength) === 2 || /^yy$/i.test(el.placeholder || ""))) v = yy;
      if (put(el, v, candidates)) { used.add(el); filled.push(name); }
    }
    if (mm && yyyy && !filled.includes("expiry month") && !filled.includes("expiry year")) {
      const el = fields.find((f) => !used.has(f) && f.tagName === "INPUT" && (ac(f).includes("cc-exp") || /exp|valid (thru|through|until)|mm ?\/ ?yy/.test(hint(f))));
      if (el) { put(el, expBox(el)); used.add(el); filled.push("expiry"); }
    }
    return filled;
  }

  function fillPerson(d, fields) {
    const parts = (d.full_name || "").trim().split(/\s+/).filter(Boolean);
    const first = parts[0] || "", last = parts.length > 1 ? parts[parts.length - 1] : "";
    const bday = d.birthday || "";
    const bm = /^(\d{4})-(\d{2})-(\d{2})$/.exec(bday);
    const rules = [
      ["email", d.email, ["email"], /e ?mail/, null, (f) => f.type !== "password"],
      ["phone", d.phone, ["tel", "tel-national"], /phone|mobile|\btel\b|cell/],
      ["first name", first, ["given-name"], /first ?name|\bfname\b|given ?name|forename/],
      ["last name", last, ["family-name"], /last ?name|\blname\b|surname|family ?name/],
      ["name", d.full_name, ["name"], /full ?name|your name|\bname\b/, null, (f) => !/user|login|company|business|organi|card|first|last|given|family|middle|nick|display|country|file|host|domain/.test(hint(f))],
      ["company", d.company, ["organization"], /company|organi[sz]ation|business ?name|employer/],
      ["address line 2", d.line2, ["address-line2"], /address.{0,6}(line)? ?2|\bapt\b|apartment|suite|\bunit\b/],
      ["address", d.line1, ["address-line1", "street-address"], /address.{0,6}(line)? ?1|street|^address$|\baddress\b/, null, (f) => !/e ?mail|line ?2|\b2\b/.test(hint(f))],
      ["city", d.city, ["address-level2"], /\bcity\b|town|locality/],
      ["state", d.region, ["address-level1"], /\bstate\b|province|region|county/, [d.region]],
      ["ZIP", d.postal, ["postal-code"], /\bzip|postal|post ?code/],
      ["country", d.country, ["country", "country-name"], /country/, [d.country]],
    ];
    const filled = apply(rules, fields);
    if (bm) {
      const el = fields.find((f) => ac(f).includes("bday") || /birth|\bdob\b/.test(hint(f)));
      if (el && el.tagName === "INPUT") { put(el, el.type === "date" ? bday : `${bm[2]}/${bm[3]}/${bm[1]}`); filled.push("birthday"); }
    }
    return filled;
  }

  window.__jaword = {
    fill(d) {
      const fields = controls(document).filter(usable);
      const filled = d.kind === "login" ? fillLogin(d, fields) : d.kind === "card" ? fillCard(d, fields) : d.kind === "person" ? fillPerson(d, fields) : [];
      return { filled, fields: fields.length };
    },
    // What this page is asking for, so the popup can say what a click will do.
    scan() {
      const fields = controls(document).filter(usable);
      const { user, pw } = loginFields(fields);
      const card = fields.some((f) => ac(f).includes("cc-number") || /(card|cc|gift).{0,14}(number|num\b|no\b|#)|cardnumber|ccnum/.test(hint(f)));
      const address = fields.some((f) => ["address-line1", "street-address", "postal-code"].some((t) => ac(f).includes(t)) || /street|address.{0,6}(line)? ?1|\bzip|postal/.test(hint(f)));
      return { user: !!user, pass: !!pw, card, address };
    },
    // Origins of embedded frames, so the popup can ask to reach a payment form inside one.
    frames() {
      const out = new Set();
      for (const f of document.querySelectorAll("iframe")) {
        try { const u = new URL(f.src, location.href); if (u.protocol === "https:" && u.origin !== location.origin) out.add(u.origin); } catch (_) { /* no usable src */ }
      }
      return [...out];
    },
    // What is typed into the login form right now, for "save this login".
    read() {
      const fields = controls(document).filter(usable);
      const pw = fields.find((f) => f.type === "password" && f.value);
      if (!pw) return null;
      const before = fields.slice(0, fields.indexOf(pw)).filter((f) => f.tagName === "INPUT" && ["text", "email", "tel", ""].includes(f.type || "") && f.value);
      const user = before.filter((f) => f.form && f.form === pw.form).pop() || before.pop() || null;
      return { username: user ? user.value : "", password: pw.value };
    },
  };
})();
