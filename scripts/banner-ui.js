/**
 * Fork: warning banner UI (replaces the look of upstream's showWarningBanner).
 *
 * Plain-language titles, solid high-contrast colours, no emoji, and a report-first flow:
 *   1. "Report it to <company>" opens a short form inside the banner
 *      (where the link came from, sender/subject, "did you type your password?").
 *   2. The answer is sent as a `user_report` webhook (same payload as the block-page form).
 *   3. Only then does "Leave this page" become the main action.
 *
 * Rendered in a closed shadow root: the page's CSS can't restyle it and the page's scripts can't reach its elements.
 * The report form itself runs only in an extension frame (report-frame.html, scripts/modules/report-frame.js), so
 * the page can't see what the user types into it, even with capturing key listeners, and gets no message about it.
 * If that frame can't load, the banner says how to contact the company instead. It never builds the form in the
 * page, where the page's own capturing key listeners could read it (code check C-3).
 * Content scripts share one isolated world, so content.js calls GuardianBanner.render(...).
 */
// eslint-disable-next-line no-unused-vars
var GuardianBanner = (function () {
  "use strict";

  const shadows = new WeakMap();
  const state = new WeakMap(); // per banner: { step, report }

  const THEMES = {
    danger: { bg: "#A32D2D", fg: "#FFFFFF", sub: "#FCEBEB", line: "#E24B4A", btnBg: "#FFFFFF", btnFg: "#791F1F" },
    caution: { bg: "#FAEEDA", fg: "#412402", sub: "#633806", line: "#EF9F27", btnBg: "#633806", btnFg: "#FAEEDA" },
    info: { bg: "#E6F1FB", fg: "#042C53", sub: "#0C447C", line: "#85B7EB", btnBg: "#0C447C", btnFg: "#E6F1FB" },
  };

  const clip = (s, n) => String(s || "").trim().slice(0, n);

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

  // Shield outline icon (inline SVG; no emoji, no external fonts).
  function shield(size) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", size);
    svg.setAttribute("height", size);
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    for (const d of ["M12 3l8 3v6c0 5-3.5 8.5-8 9-4.5-.5-8-4-8-9V6z", "M9 12l2 2 4-4"]) {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      svg.append(p);
    }
    return svg;
  }

  function css(t, compact) {
    return `
      :host { all: initial; }
      * { box-sizing: border-box; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
      .bar { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 16px; align-items: start;
             background: ${t.bg}; color: ${t.fg}; padding: ${compact ? "8px 16px" : "14px 18px"};
             border-bottom: 1px solid ${t.line}; box-shadow: 0 2px 8px rgba(0,0,0,.25); text-align: left; }
      .brand { display: flex; gap: 8px; align-items: center; font-size: 12px; line-height: 1.25; color: ${t.fg}; padding-top: 2px; }
      .brand b { font-weight: 600; }
      .title { font-size: ${compact ? "14px" : "17px"}; font-weight: 600; margin: 0; color: ${t.fg}; line-height: 1.3; }
      .msg { font-size: 14px; line-height: 1.5; margin: 3px 0 0; color: ${t.sub}; }
      .urgent { font-size: 14px; font-weight: 600; margin: 8px 0 0; color: ${t.fg}; }
      .acts { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 12px; }
      button { font: inherit; font-size: 14px; cursor: pointer; border-radius: 6px; padding: 7px 14px;
               border: 1px solid ${t.fg}; background: transparent; color: ${t.fg}; line-height: 1.2; }
      button.primary { background: ${t.btnBg}; color: ${t.btnFg}; border-color: ${t.btnBg}; font-weight: 600; }
      button:focus-visible, a:focus-visible { outline: 2px solid ${t.fg}; outline-offset: 2px; }
      a { color: ${t.fg}; }
      .link { background: none; border: 0; padding: 0; font-size: 13px; text-decoration: underline; color: ${t.fg}; }
      .why { font-size: 13px; line-height: 1.5; margin-top: 12px; padding-top: 8px; border-top: 1px solid ${t.line}; color: ${t.sub}; }
      .why b { color: ${t.fg}; font-weight: 600; }
      .x { border: 0; background: transparent; font-size: 22px; line-height: 1; padding: 0 4px; color: ${t.fg}; }
      [hidden] { display: none !important; }
    `;
  }

  function getShadow(host) {
    let sr = shadows.get(host);
    if (!sr) {
      sr = host.attachShadow({ mode: "closed" });
      for (const type of ["keydown", "keyup", "keypress", "beforeinput", "input", "paste", "compositionend"]) {
        sr.addEventListener(type, (e) => e.stopPropagation());
      }
      shadows.set(host, sr);
    }
    return sr;
  }

  function texts(kind, opts) {
    const company = opts.company;
    const reporting = opts.canReport;
    const dont = "Don't type your password or any codes here.";
    const tell = reporting ? ` Tell ${company} where you found this link, so they can remove it for everyone.` : "";
    switch (kind) {
      case "scanning":
        return { title: "Checking this sign-in page before you type anything…", msg: "" };
      case "rogue":
        return { title: "Stop: this app is trying to get into your Microsoft 365 account",
                 msg: "Don't approve it or accept any permissions." + tell };
      case "squatting":
        return { title: opts.protectedDomain ? `Be careful: this address imitates ${opts.protectedDomain}` : "Be careful: this web address imitates a trusted site",
                 msg: "It isn't one of your organisation's sites. Don't sign in or download anything unless " + company + " confirms it's genuine." };
      case "critical":
        return { title: "Stop: this isn't a real Microsoft sign-in page", msg: dont + " It's designed to steal your Microsoft 365 account." + tell };
      default: // high / warning
        return { title: "Be careful: this may not be a real Microsoft sign-in page", msg: dont + tell };
    }
  }

  // Upstream reasons are technical; say the common ones in plain words.
  function friendlyReason(reason) {
    const r = String(reason || "");
    const m = r.match(/Form action\s+"?(https?:\/\/[^"\s]+)"?/i);
    if (m) {
      let host = m[1];
      try { host = new URL(m[1]).hostname; } catch (_) {}
      return `the sign-in form sends your details to ${host} instead of Microsoft.`;
    }
    if (/domain squatting|typosquat/i.test(r)) return "the web address is a close copy of a trusted one.";
    if (/rogue/i.test(r)) return "this app is on a list of apps known to be used in attacks.";
    return clip(r.replace(/^(CRITICAL THREATS DETECTED|THREAT DETECTED):\s*/i, ""), 220);
  }

  function leavePage() {
    try {
      if (history.length > 1) { history.back(); return; }
    } catch (_) {}
    location.replace("about:blank");
  }

  /**
   * opts: { kind, reason, protectedDomain, branding, onDismiss(), onLayout(), onFalsePositive(), details }
   * kind: scanning | critical | rogue | high | squatting | warning
   */
  function render(host, opts, internal) {
    const st = state.get(host) || { step: "initial", report: null };
    if (!state.has(host)) listenForFrame(host, st);
    state.set(host, st);
    // A re-scan or late branding must not wipe a form the user is filling in or a thank-you they haven't read.
    if (!internal && st.step !== "initial") return;
    st.kind = opts.kind;

    const b = opts.branding || {};
    const wh = b.genericWebhook;
    const company = clip(b.companyName, 60) || clip(b.productName, 60) || "IT";
    const phone = clip(b.supportPhone, 40);
    // The background gives content scripts { enabled, configured, events } without the URL.
    const canReport = !!(wh && wh.enabled && (wh.configured || wh.url) && Array.isArray(wh.events) && wh.events.includes("user_report"));
    const kind = opts.kind;
    const compact = kind === "scanning";
    const theme = compact ? THEMES.info : (kind === "critical" || kind === "rogue") ? THEMES.danger : THEMES.caution;
    const t = texts(kind, { company, canReport, protectedDomain: opts.protectedDomain });

    const sr = getShadow(host);
    const layout = () => { try { opts.onLayout && opts.onLayout(); } catch (_) {} };

    const brand = el("div", { class: "brand" }, shield(compact ? 18 : 24),
      compact ? el("span", { text: company === "IT" ? "" : company })
              : el("span", {}, "Protected by", el("br"), el("b", { text: company === "IT" ? "your IT team" : company })));

    const close = el("button", { class: "x", type: "button", "aria-label": "Dismiss warning", title: "Dismiss",
      on: { click: () => opts.onDismiss && opts.onDismiss() } }, "×");

    const callBtn = phone
      ? el("button", { type: "button", on: { click: () => { location.href = "tel:" + phone.replace(/[^\d+]/g, ""); } } }, "Call " + phone)
      : null;

    let body;
    if (compact) {
      body = el("p", { class: "title" }, t.title);
    } else if (st.step === "thanks") {
      const pw = st.report && (st.report.enteredPassword === "yes" || st.report.enteredPassword === "unsure");
      const fromEmail = st.report && st.report.source && st.report.source.type === "email";
      body = el("div", {},
        el("p", { class: "title" }, `Thanks, ${company} has your report`),
        el("p", { class: "msg" }, (fromEmail ? "They'll remove this email from everyone else's mailbox. " : "") + "Now close this page."),
        pw ? el("p", { class: "urgent" }, phone ? `You may have typed your password: call ${company} now on ${phone} so they can secure your account.`
                                                 : `You may have typed your password: contact ${company} now so they can secure your account.`) : null,
        el("div", { class: "acts" },
          el("button", { class: "primary", type: "button", on: { click: leavePage } }, "Leave this page"),
          pw ? callBtn : null));
    } else if (st.step === "frame") {
      body = buildFrame();
    } else if (st.step === "unavailable") {
      body = el("div", {},
        el("p", { class: "title" }, "The report form didn't open"),
        el("p", { class: "msg" }, phone ? `Call ${company} on ${phone} to report this page.` : `Contact ${company} to report this page.`),
        el("div", { class: "acts" },
          el("button", { class: "primary", type: "button", on: { click: leavePage } }, "Leave this page"),
          callBtn,
          el("button", { class: "link", type: "button", on: { click: () => { st.step = "initial"; render(host, opts, true); } } }, "Back")));
    } else {
      const why = el("div", { class: "why" }, el("b", {}, "Why we flagged it: "), friendlyReason(opts.reason), " ",
        opts.onFalsePositive ? el("button", { class: "link", type: "button", on: { click: (e) => opts.onFalsePositive(e) } }, "Think this is wrong?") : null);
      const acts = canReport
        ? [el("button", { class: "primary", type: "button", on: { click: () => { st.step = "frame"; render(host, opts, true); } } }, `Report it to ${company}`),
           callBtn,
           el("button", { class: "link", type: "button", on: { click: leavePage } }, "Leave without reporting")]
        : [el("button", { class: "primary", type: "button", on: { click: leavePage } }, "Leave this page"), callBtn];
      body = el("div", {}, el("p", { class: "title" }, t.title), el("p", { class: "msg" }, t.msg), el("div", { class: "acts" }, acts), why);
    }

    // The report form in an extension frame. If the frame isn't up in 4 seconds, say how to report it instead.
    function buildFrame() {
      const wrap = el("div", {}, el("p", { class: "msg" }, "Opening the report form…"));
      const fallback = () => { if (st.step === "frame") { st.step = "unavailable"; st.token = null; render(host, opts, true); } };
      const d = opts.details || {};
      st.ready = false;
      st.onFrame = { layout, opts };
      chrome.runtime.sendMessage({
        type: "report_frame_open",
        kind: opts.kind,
        reason: clip(opts.reason, 500),
        rule: clip(typeof d.rule === "object" && d.rule ? d.rule.id || d.rule.type || d.rule.description : d.rule, 200),
        referrer: clip(document.referrer, 2048),
      }).then((r) => {
        if (!r || !r.success || st.step !== "frame") return fallback();
        st.token = r.token;
        st.frameEl = el("iframe", { src: r.url, title: `Report this page to ${company}`,
          style: "display:block;width:100%;max-width:680px;height:300px;border:0;background:transparent;color-scheme:normal" });
        wrap.replaceChildren(st.frameEl);
        setTimeout(() => { if (!st.ready) fallback(); }, 4000);
        layout();
      }).catch(fallback);
      return wrap;
    }

    sr.replaceChildren(el("style", { text: css(theme, compact) }),
      el("div", { class: "bar", role: compact ? "status" : "alert" }, brand, body, compact ? el("span") : close));
    // Let the page push its content below the banner after the browser lays it out.
    requestAnimationFrame(layout);
  }

  // Messages about this banner's report frame come from the background (never from the page), for this tab and
  // frame only, and must carry the banner's current token.
  function listenForFrame(host, st) {
    chrome.runtime.onMessage.addListener((m) => {
      if (!m || m.type !== "guardian_report_frame" || !st.token || m.token !== st.token || st.step !== "frame") return;
      const { layout, opts } = st.onFrame || {};
      if (m.event === "ready") st.ready = true;
      else if (m.event === "height" && st.frameEl) {
        st.frameEl.style.height = `${Math.max(120, Math.min(900, Number(m.height) || 0))}px`;
        if (layout) layout();
      } else if (m.event === "cancel") {
        st.step = "initial";
        st.token = null;
        render(host, opts, true);
      } else if (m.event === "done") {
        st.step = "thanks";
        st.token = null;
        st.report = { enteredPassword: String(m.enteredPassword || ""), source: { type: String(m.sourceType || "") } };
        render(host, opts, true);
      }
    });
  }

  return { render };
})();
