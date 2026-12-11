import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { CONTENT_SCRIPT_MESSAGES, isExtensionPage, mayHandle } from "../scripts/modules/message-policy.js";

const BASE = "chrome-extension://abc/";
const contentScript = { tab: { id: 7 }, frameId: 0, url: "https://evil.example/login" };
const optionsPage = { url: BASE + "options/options.html" };
const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

test("content scripts can't read the managed policy, change settings or read stored data", () => {
  for (const type of [
    "GET_POLICIES",
    "UPDATE_CONFIG",
    "GET_STORED_DEBUG_DATA",
    "REQUEST_POLICY",
    "CONFIG_UPDATED",
    "UPDATE_BRANDING",
    "force_update_detection_rules",
    "report_frame_context",
    "report_frame_send",
    "block_report_check",
    "ping",
    undefined,
  ]) {
    assert.equal(mayHandle(contentScript, type, BASE), false, String(type));
  }
});

test("this extension's own pages may send any message", () => {
  for (const type of ["GET_POLICIES", "UPDATE_CONFIG", "GET_STORED_DEBUG_DATA", "ping"]) {
    assert.equal(mayHandle(optionsPage, type, BASE), true, type);
  }
});

test("a sender without an address, or with one that only looks like ours, is not an extension page", () => {
  assert.equal(isExtensionPage({}, BASE), false);
  assert.equal(isExtensionPage(undefined, BASE), false);
  assert.equal(isExtensionPage({ url: "https://abc/options.html" }, BASE), false);
  assert.equal(isExtensionPage({ url: "chrome-extension://abcd/options.html" }, BASE), false);
  assert.equal(isExtensionPage({ url: BASE + "options.html" }, ""), false);
  assert.equal(isExtensionPage({ url: BASE + "blocked.html?details=x" }, BASE), true);
});

test("every message the content scripts send, and the background handles, is allowed; nothing else is", () => {
  const sent = new Set();
  for (const file of ["scripts/content.js", "scripts/banner-ui.js"]) {
    for (const m of read(file).matchAll(/sendMessage\(\s*\{\s*type:\s*"([A-Za-z_]+)"/g)) sent.add(m[1]);
  }
  const handled = new Set([...read("scripts/background.js").matchAll(/case "([A-Za-z_]+)":/g)].map((m) => m[1]));
  for (const type of ["GET_CONFIG", "send_webhook", "report_frame_open", "block_report_open"]) {
    assert.ok(sent.has(type), `the scan should find ${type}`);
  }
  for (const type of sent) {
    if (handled.has(type)) assert.ok(CONTENT_SCRIPT_MESSAGES.has(type), `${type} is sent by a content script`);
  }
  for (const type of CONTENT_SCRIPT_MESSAGES) {
    assert.ok(sent.has(type) && handled.has(type), `${type} is allowed but no content script sends it`);
  }
});
