/**
 * Fork: the warning banner's report form runs in an extension page (report-frame.html) inside the banner, not in
 * the page. The page can't read what the user types there (its key, input and paste listeners never see the frame's
 * events), can't fill or click the form, and gets no message when the report is sent.
 *
 * Flow: the banner (content script) asks the background for a token, bound to its tab and frame and to the page
 * address the browser reports. The frame gets the token in its URL fragment and asks the background for its context;
 * the background answers only a frame of this extension in that same tab. The frame sends the report through the
 * background, which builds the payload from the stored context (address, reason, rule), not from the frame. The
 * background tells the banner (ready, height, cancel, done) with tabs.sendMessage to that frame only.
 */

export const FRAME_TTL_MS = 30 * 60 * 1000;
export const MAX_FRAMES = 20;
export const SOURCE_TYPES = ["email", "sharedfile", "teams", "sms", "web", "unknown"];
export const PASSWORD_ANSWERS = ["no", "yes", "unsure"];
export const BANNER_KINDS = ["critical", "rogue", "high", "squatting", "warning"];

const clip = (s, n) => String(s ?? "").trim().slice(0, n);
const isToken = (t) => typeof t === "string" && /^[0-9a-f]{32}$/.test(t);

export function newToken(cryptoObj = globalThis.crypto) {
  const b = new Uint8Array(16);
  cryptoObj.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

// store: { get(): Promise<object>, set(object): Promise<void> } (chrome.storage.session in the extension).
export class ReportFrames {
  constructor(store, now = () => Date.now(), tokenFn = newToken) {
    this.store = store;
    this.now = now;
    this.tokenFn = tokenFn;
  }

  async load() {
    const all = (await this.store.get()) || {};
    const t = this.now();
    const live = {};
    for (const [k, v] of Object.entries(all)) if (isToken(k) && v && t - v.created < FRAME_TTL_MS) live[k] = v;
    return live;
  }

  // From a content script: the banner, or the redirect to blocked.html. Returns a token, or "" when the sender isn't a tab.
  async open(sender, msg) {
    if (!sender || !sender.tab || typeof sender.tab.id !== "number") return "";
    const all = await this.load();
    const newest = (a, b) => b[1].created - a[1].created || (b[1].seq || 0) - (a[1].seq || 0);
    const kept = Object.entries(all).sort(newest).slice(0, MAX_FRAMES - 1);
    const seq = Math.max(0, ...Object.values(all).map((v) => v.seq || 0)) + 1;
    const token = this.tokenFn();
    const kind = BANNER_KINDS.includes(msg?.kind) ? msg.kind : "warning";
    const next = Object.fromEntries(kept);
    next[token] = {
      tabId: sender.tab.id,
      frameId: typeof sender.frameId === "number" ? sender.frameId : 0,
      url: clip(sender.url, 2048),
      kind,
      reason: clip(msg?.reason, 500),
      rule: clip(msg?.rule, 200),
      referrer: clip(msg?.referrer, 2048),
      created: this.now(),
      seq,
    };
    await this.store.set(next);
    return token;
  }

  // From this extension's page (report-frame.html or blocked.html), only in the tab the token was issued to.
  async get(token, sender, framePageUrl) {
    if (!isToken(token) || !sender || !sender.tab) return null;
    if (typeof sender.url !== "string" || !sender.url.startsWith(framePageUrl)) return null;
    const ctx = (await this.load())[token];
    if (!ctx || ctx.tabId !== sender.tab.id) return null;
    return ctx;
  }

  async remove(token) {
    const all = await this.load();
    delete all[token];
    await this.store.set(all);
  }
}

// What the frame may show: the banner's colours and who to report to. Never the webhook settings.
export function frameView(ctx, branding) {
  const b = branding || {};
  return {
    kind: ctx.kind,
    company: clip(b.companyName, 60) || clip(b.productName, 60) || "IT",
    phone: clip(b.supportPhone, 40),
  };
}

// The block page's user_report. blocked.html is web-accessible, so any site can open it with made-up details in its
// URL. The address, reason and rule come from the context the content script stored (with this same class) just
// before it redirected to blocked.html; only the user's answers come from the page. The webhook manager then keeps
// known fields only.
export function blockReportData(ctx, data) {
  return {
    ...(data && typeof data === "object" ? data : {}),
    url: ctx.url,
    blockedReason: ctx.reason,
    rule: ctx.rule,
    referrer: ctx.referrer,
    reportedFrom: "block_page",
  };
}

const EMAIL_RE = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]{2,}$/;

// The user_report payload: address, reason and rule from the stored context; only the answers from the frame.
// Returns null when the answers are incomplete or malformed.
export function reportData(ctx, form, nowIso = new Date().toISOString()) {
  const s = (form && form.source) || {};
  const type = SOURCE_TYPES.includes(s.type) ? s.type : "";
  const pw = PASSWORD_ANSWERS.includes(form?.enteredPassword) ? form.enteredPassword : "";
  if (!type || !pw) return null;
  const sender = clip(s.sender, 320);
  const addr = clip(s.senderAddress, 320).toLowerCase();
  let site = "";
  if (type === "web" && s.site) {
    try {
      const u = new URL(clip(s.site, 2048));
      if (/^https?:$/.test(u.protocol)) site = u.href;
    } catch (_) {}
  }
  return {
    url: ctx.url,
    blockedReason: ctx.reason,
    rule: ctx.rule,
    referrer: ctx.referrer,
    source: {
      type,
      label: clip(s.label, 40),
      sender,
      senderAddress: EMAIL_RE.test(addr) ? addr : "",
      subject: type === "email" ? clip(s.subject, 300) : "",
      receivedAround: "",
      sharedBy: type === "sharedfile" ? clip(s.sharedBy, 200) : "",
      site,
      note: "",
    },
    enteredPassword: pw,
    timestamp: nowIso,
    reportedFrom: "warning_banner",
  };
}
