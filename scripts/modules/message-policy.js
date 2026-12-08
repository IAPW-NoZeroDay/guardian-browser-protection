/**
 * Fork: which runtime messages the background accepts from a content script.
 *
 * Content scripts run inside web pages, in the page's renderer process, so the background trusts them less than
 * this extension's own pages (popup, options, blocked.html, report-frame.html). A content script may send only the
 * messages listed here; anything else (reading the managed policy, changing settings, reading stored data) is
 * refused. tests/message-policy.test.js checks this list against what content.js and banner-ui.js actually send.
 */
export const CONTENT_SCRIPT_MESSAGES = new Set([
  // Detection and verdicts for the sender's own tab
  "FLAG_MS_LOGIN_ON_UNKNOWN_DOMAIN",
  "FLAG_ROGUE_APP",
  "UPDATE_VERDICT_TO_SAFE",
  "REQUEST_SHOW_VALID_BADGE",
  "CHECK_ROGUE_APP",
  "check_domain_squatting",
  "get_detection_rules",
  "REDIRECT_TO_BLOCKED_PAGE",
  // Settings, with the webhook URL and headers removed by the background
  "GET_CONFIG",
  "GET_BRANDING_CONFIG",
  // Events and reports
  "protection_event",
  "send_cipp_report",
  "send_webhook",
  "report_frame_open",
  "block_report_open",
]);

// True for this extension's own pages. A content script's sender.url is the address of the page it runs in.
export function isExtensionPage(sender, extensionBaseUrl) {
  return (
    typeof sender?.url === "string" &&
    typeof extensionBaseUrl === "string" &&
    extensionBaseUrl !== "" &&
    sender.url.startsWith(extensionBaseUrl)
  );
}

export function mayHandle(sender, messageType, extensionBaseUrl) {
  return isExtensionPage(sender, extensionBaseUrl) || CONTENT_SCRIPT_MESSAGES.has(messageType);
}
