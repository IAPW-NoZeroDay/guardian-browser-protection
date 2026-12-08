import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { ReportFrames, frameView, reportData, blockReportData, FRAME_TTL_MS, MAX_FRAMES } from "../scripts/modules/report-frame.js";

const PAGE = "chrome-extension://abc/report-frame.html";
function memStore() {
  let v = {};
  return { get: async () => JSON.parse(JSON.stringify(v)), set: async (o) => { v = JSON.parse(JSON.stringify(o)); } };
}
let n = 0;
const tok = () => (n++).toString(16).padStart(32, "0");
const banner = { tab: { id: 7 }, frameId: 0, url: "https://evil.example/login" };
const frame = { tab: { id: 7 }, frameId: 3, url: PAGE + "#x" };

test("a token is issued only to a tab, and bound to the page address the browser reports", async () => {
  const f = new ReportFrames(memStore(), () => 1000, tok);
  assert.equal(await f.open({ url: "chrome-extension://abc/popup.html" }, {}), "");
  const t = await f.open(banner, { kind: "critical", reason: "r", url: "https://spoofed.example/" });
  const ctx = await f.get(t, frame, PAGE);
  assert.equal(ctx.url, "https://evil.example/login", "the message can't choose the address");
  assert.equal(ctx.kind, "critical");
});

test("context goes only to this extension's report page in the same tab, before it expires", async () => {
  let now = 1000;
  const f = new ReportFrames(memStore(), () => now, tok);
  const t = await f.open(banner, { kind: "nonsense" });
  assert.equal((await f.get(t, frame, PAGE)).kind, "warning", "unknown kinds fall back");
  assert.equal(await f.get(t, { ...frame, tab: { id: 8 } }, PAGE), null, "another tab");
  assert.equal(await f.get(t, { ...frame, url: "https://evil.example/" }, PAGE), null, "the page itself");
  assert.equal(await f.get(t, { ...frame, url: "chrome-extension://abc/popup.html" }, PAGE), null, "another extension page");
  assert.equal(await f.get("f".repeat(32), frame, PAGE), null, "unknown token");
  assert.equal(await f.get("not-a-token", frame, PAGE), null);
  now += FRAME_TTL_MS + 1;
  assert.equal(await f.get(t, frame, PAGE), null, "expired");
});

test("tokens are capped and removed after use", async () => {
  const f = new ReportFrames(memStore(), () => 1000, tok);
  const first = await f.open(banner, {});
  for (let i = 0; i < MAX_FRAMES + 5; i++) await f.open(banner, {});
  assert.equal(Object.keys(await f.load()).length, MAX_FRAMES);
  assert.equal(await f.get(first, frame, PAGE), null, "oldest dropped");
  const t = await f.open(banner, {});
  await f.remove(t);
  assert.equal(await f.get(t, frame, PAGE), null);
});

test("the frame sees colours and who to report to, never webhook settings", () => {
  const v = frameView({ kind: "rogue" }, { companyName: "Example IT", supportPhone: "555 0100", genericWebhook: { url: "https://x/?k=secret" } });
  assert.deepEqual(v, { kind: "rogue", company: "Example IT", phone: "555 0100" });
  assert.equal(frameView({ kind: "high" }, {}).company, "IT");
});

test("report payload: address, reason and rule come from the context; answers are checked", () => {
  const ctx = { url: "https://evil.example/login", reason: "Form action", rule: "r1", referrer: "https://mail.example/" };
  const d = reportData(ctx, {
    url: "https://spoofed.example/",
    source: { type: "email", label: "An email", sender: "Bad <BAD@phish.example>", senderAddress: "BAD@phish.example", subject: "Invoice", sharedBy: "x", site: "https://y/" },
    enteredPassword: "yes",
  }, "2026-12-01T00:00:00.000Z");
  assert.equal(d.url, "https://evil.example/login");
  assert.equal(d.reportedFrom, "warning_banner");
  assert.equal(d.source.senderAddress, "bad@phish.example");
  assert.equal(d.source.sharedBy, "", "only kept for the matching source type");
  assert.equal(d.source.site, "");
  assert.equal(reportData(ctx, { source: { type: "email" } }), null, "password answer required");
  assert.equal(reportData(ctx, { source: { type: "<img>" }, enteredPassword: "no" }), null, "unknown source");
  const w = reportData(ctx, { source: { type: "web", site: "javascript:alert(1)" }, enteredPassword: "no" });
  assert.equal(w.source.site, "");
  assert.equal(reportData(ctx, { source: { type: "web", site: "https://ref.example/a" }, enteredPassword: "no" }).source.site, "https://ref.example/a");
  assert.equal(reportData(ctx, { source: { type: "email", senderAddress: "not an address" }, enteredPassword: "no" }).source.senderAddress, "");
});

test("block page: a report token is answered only to blocked.html in the tab it was issued to", async () => {
  const BLOCK = "chrome-extension://abc/blocked.html";
  const f = new ReportFrames(memStore(), () => 1000, tok);
  const t = await f.open(banner, { reason: "Form action", rule: "r1" });
  const blockPage = { tab: { id: 7 }, frameId: 0, url: `${BLOCK}?details=%7B%7D&rt=${t}` };
  assert.equal((await f.get(t, blockPage, BLOCK)).url, "https://evil.example/login");
  assert.equal(await f.get(t, { ...blockPage, tab: { id: 8 } }, BLOCK), null, "another tab");
  assert.equal(await f.get(t, { ...blockPage, url: "https://evil.example/" }, BLOCK), null, "a web page");
  assert.equal(await f.get(t, { ...blockPage, url: PAGE }, BLOCK), null, "the report frame is not the block page");
  assert.equal(await f.get("", blockPage, BLOCK), null, "a block page opened without a token");
});

test("block page: address, reason and rule come from the stored context, not from the block page's URL", () => {
  const ctx = { url: "https://evil.example/login", reason: "Form action", rule: "r1", referrer: "https://mail.example/" };
  const d = blockReportData(ctx, {
    url: "https://innocent.example/",
    blockedReason: "made up",
    rule: "made-up",
    referrer: "https://made.up/",
    reportedFrom: "warning_banner",
    source: { type: "email", sender: "a@b.example" },
    enteredPassword: "no",
  });
  assert.equal(d.url, "https://evil.example/login");
  assert.equal(d.blockedReason, "Form action");
  assert.equal(d.rule, "r1");
  assert.equal(d.referrer, "https://mail.example/");
  assert.equal(d.reportedFrom, "block_page");
  assert.deepEqual(d.source, { type: "email", sender: "a@b.example" }, "the user's answers are kept");
  assert.equal(blockReportData(ctx, null).url, "https://evil.example/login");
});

test("the warning banner never builds the report form in the page", () => {
  const src = readFileSync(new URL("../scripts/banner-ui.js", import.meta.url), "utf8");
  assert.doesNotMatch(src, /el\("(input|textarea)"|createElement\("(input|textarea)"/, "no form fields in the page's DOM");
  assert.doesNotMatch(src, /webhookType:\s*"user_report"/, "reports go through the extension frame only");
});
