/**
 * Fork: the warning banner's report form (report-frame.html), shown in a frame inside the banner so the page can't
 * read or fill it (see scripts/modules/report-frame.js). It gets its token from the URL fragment, its colours and
 * company name from the background, and sends the report through the background. It never talks to the page.
 */
(function () {
  "use strict";

  const THEMES = {
    danger: { fg: "#FFFFFF", sub: "#FCEBEB", line: "#E24B4A", btnBg: "#FFFFFF", btnFg: "#791F1F", chipOnBg: "#FFFFFF", chipOnFg: "#791F1F" },
    caution: { fg: "#412402", sub: "#633806", line: "#EF9F27", btnBg: "#633806", btnFg: "#FAEEDA", chipOnBg: "#633806", chipOnFg: "#FAEEDA" },
  };
  const SOURCES = [
    ["email", "An email"],
    ["sharedfile", "A shared file"],
    ["teams", "Teams or chat"],
    ["sms", "A text message"],
    ["web", "A website"],
    ["unknown", "Not sure"],
  ];
  const EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/;
  const clip = (s, n) => String(s || "").trim().slice(0, n);
  const token = location.hash.slice(1);
  const root = document.getElementById("root");

  function el(tag, attrs, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "on") for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
      else if (k === "text") e.textContent = v;
      else e.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k) e.append(k);
    return e;
  }

  // A pasted web address, with or without https://. Returns the cleaned address, or "" if it isn't one.
  function parseSite(raw) {
    const text = String(raw || "").trim().slice(0, 2048);
    if (!text) return "";
    try {
      const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : "https://" + text);
      if (!/^https?:$/.test(u.protocol) || !/\.[a-z]{2,}$/i.test(u.hostname)) return "";
      return u.href;
    } catch (e) {
      return "";
    }
  }

  const send = (event, extra) => chrome.runtime.sendMessage({ type: "report_frame_event", token, event, ...extra }).catch(() => {});

  function applyTheme(kind) {
    const t = kind === "critical" || kind === "rogue" ? THEMES.danger : THEMES.caution;
    const s = document.body.style;
    s.setProperty("--fg", t.fg);
    s.setProperty("--sub", t.sub);
    s.setProperty("--line", t.line);
    s.setProperty("--btn-bg", t.btnBg);
    s.setProperty("--btn-fg", t.btnFg);
    s.setProperty("--chip-on-bg", t.chipOnBg);
    s.setProperty("--chip-on-fg", t.chipOnFg);
  }

  function buildForm(view) {
    const company = view.company;
    const phone = view.phone;
    const sel = { src: "", pw: "" };
    const err = el("div", { class: "err", role: "alert", hidden: true });
    const sender = el("input", { type: "text", maxlength: "320", autocomplete: "off", placeholder: "name@company.com", "aria-label": "Who was it from?" });
    const subject = el("input", { type: "text", maxlength: "300", autocomplete: "off", placeholder: "Invoice 4471 shared with you", "aria-label": "Subject line" });
    const sharedBy = el("input", { type: "text", maxlength: "200", autocomplete: "off", placeholder: "Jane at Contoso Supply", "aria-label": "Who shared it" });
    const emailBox = el("div", { hidden: true, style: "display:grid;gap:8px" },
      el("label", {}, "Who was it from?", sender, el("span", { class: "hint", text: "Copy the address from the email's From line." })),
      el("label", {}, "Subject line", subject));
    const sharedBox = el("div", { hidden: true }, el("label", {}, "Who shared it with you, or which company?", sharedBy));
    const site = el("input", { type: "text", maxlength: "2048", autocomplete: "off", placeholder: "https://example.com/page", "aria-label": "Which website?" });
    const siteBox = el("div", { hidden: true }, el("label", {}, "Which website?", site,
      el("span", { class: "hint", text: "Copy the address from the tab where you clicked the link, if you still have it." })));
    const chipRow = (items, key, onPick) => {
      const row = el("div", { class: "chips", role: "group" });
      for (const [val, label] of items) {
        row.append(el("button", { class: "chip", type: "button", "aria-pressed": "false", "data-v": val,
          on: { click: () => {
            sel[key] = val;
            row.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.v === val)));
            if (onPick) onPick(val);
            err.hidden = true;
          } } }, label));
      }
      return row;
    };
    const srcRow = chipRow(SOURCES, "src", (v) => { emailBox.hidden = v !== "email"; sharedBox.hidden = v !== "sharedfile"; siteBox.hidden = v !== "web"; });
    const pwRow = chipRow([["no", "No"], ["yes", "Yes"], ["unsure", "Not sure"]], "pw");
    const sendBtn = el("button", { class: "primary", type: "button" }, `Send to ${company}`);

    sendBtn.addEventListener("click", async () => {
      const fail = (m) => { err.textContent = m; err.hidden = false; };
      if (!sel.src) return fail("Pick where the link came from.");
      const raw = clip(sender.value, 320);
      const m = raw.match(/<([^<>\s]+@[^<>\s]+)>/) || raw.match(/([^\s<>"]+@[^\s<>"]+\.[^\s<>"]{2,})/);
      const addr = m && EMAIL_RE.test(m[1]) ? m[1].toLowerCase() : "";
      if (sel.src === "email" && !raw && !clip(subject.value, 300)) return fail("Add the sender's address or the subject, so the email can be found.");
      if (sel.src === "email" && raw && !addr) return fail("That sender doesn't look like an email address.");
      const siteUrl = sel.src === "web" ? parseSite(site.value) : "";
      if (sel.src === "web" && clip(site.value, 2048) && !siteUrl) return fail("That doesn't look like a web address. Copy it from the address bar.");
      if (!sel.pw) return fail("Tell us whether you typed your password.");
      const label = (SOURCES.find((s) => s[0] === sel.src) || [])[1] || sel.src;
      const form = {
        source: { type: sel.src, label, sender: raw, senderAddress: addr, subject: clip(subject.value, 300), sharedBy: clip(sharedBy.value, 200), site: siteUrl },
        enteredPassword: sel.pw,
      };
      sendBtn.disabled = true;
      sendBtn.textContent = "Sending…";
      try {
        const r = await chrome.runtime.sendMessage({ type: "report_frame_send", token, form });
        if (!r || !r.success) throw new Error((r && r.error) || "not sent");
        root.replaceChildren(el("p", { class: "msg" }, "Sent."));
      } catch (e) {
        sendBtn.disabled = false;
        sendBtn.textContent = `Send to ${company}`;
        fail(phone ? `That didn't send. Call ${company} on ${phone} instead.` : `That didn't send. Contact ${company} instead.`);
      }
    });

    return el("div", {},
      el("p", { class: "title" }, "Where did this link come from?"),
      el("div", { class: "form" },
        el("div", {}, srcRow), emailBox, sharedBox, siteBox,
        el("div", {}, el("p", { class: "q" }, "Did you type your password on this page?"), pwRow),
        err),
      el("div", { class: "acts" }, sendBtn,
        el("button", { class: "link", type: "button", on: { click: () => send("cancel") } }, "Cancel")));
  }

  async function start() {
    let r = null;
    try { r = await chrome.runtime.sendMessage({ type: "report_frame_context", token }); } catch (_) {}
    if (!r || !r.success || !r.view) {
      // Opened some other way (another site framing this page, an expired token): show nothing useful.
      applyTheme("warning");
      root.replaceChildren(el("p", { class: "msg" }, "This form only opens from a warning."));
      return;
    }
    applyTheme(r.view.kind);
    root.replaceChildren(buildForm(r.view));
    // The banner sizes the frame to fit, so the form never scrolls inside it.
    let last = 0;
    new ResizeObserver(() => {
      const h = Math.ceil(document.body.getBoundingClientRect().height) + 4;
      if (h !== last) { last = h; send("height", { height: h }); }
    }).observe(document.body);
    const first = root.querySelector("button.chip");
    if (first) first.focus();
  }

  start();
})();
