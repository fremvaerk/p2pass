// The background service worker: the only part that talks to the native host (design 2026-11-19
// §6.1). It takes a message only from a context that may send it (`contexts.ts`). A refused
// message gets no answer, and its content is never logged; no log line holds a password, a token
// or a frame of the desktop.

import type { PopupMessage } from "../shared/internal.ts";
import { HOST_NAME } from "../shared/protocol.ts";
import { PopupApi } from "./api.ts";
import { allowed, classifySender } from "./contexts.ts";
import { HostPort } from "./port.ts";
import { FrameRegistry } from "./registry.ts";
import { initTokenStorage } from "./token.ts";

const ownId = chrome.runtime.id;
const popupUrl = chrome.runtime.getURL("popup.html");

// Before any read or write of the token (each token function also waits for it).
initTokenStorage().catch(() => {
  console.error("p2pass: the token storage is not limited to trusted contexts; no token is used");
});

const port = new HostPort(() => {
  const native = chrome.runtime.connectNative(HOST_NAME);
  // Reads the error of a host that did not start or exited, so that Chrome does not report it as
  // unchecked. The port closes either way.
  native.onDisconnect.addListener(() => void chrome.runtime.lastError);
  return native;
});
const registry = new FrameRegistry((tabId, message) => chrome.tabs.sendMessage(tabId, message));
const api = new PopupApi({
  port,
  registry,
  deliver: (tabId, message, options) => chrome.tabs.sendMessage(tabId, message, options),
  notify: () => {
    // No popup open: nobody receives it.
    chrome.runtime.sendMessage({ type: "Refresh" }).catch(() => {});
  },
});

function isText(value: unknown): value is string {
  return typeof value === "string";
}

/** The api call of a popup message; `null` when its fields are not those of its type, or when
 * this task has no handler for it yet (the pending save: Task 14). */
function popupCall(message: Record<string, unknown>): Promise<unknown> | null {
  const type = message.type as PopupMessage["type"];
  switch (type) {
    case "PopupState":
      return Number.isSafeInteger(message.tab) && (message.tab as number) >= 0
        ? api.state(message.tab as number)
        : null;
    case "PopupFill":
      return isText(message.ref) ? api.fill(message.ref) : null;
    case "PopupSearch":
      return isText(message.query) ? api.search(message.query) : null;
    case "PopupPair":
      return isText(message.label) ? api.pair(message.label) : null;
    case "PopupOpenEntry":
      return isText(message.ref) ? api.openEntry(message.ref) : null;
    case "PopupShowApp":
      return api.showApp();
    default:
      return null;
  }
}

// Registered at the top level, so that a message that starts the worker finds it.
chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  const kind = classifySender(sender, ownId, popupUrl);
  if (kind === null) {
    console.warn("p2pass: refused a message from an unknown sender");
    return;
  }
  const fields: Record<string, unknown> =
    typeof message === "object" && message !== null ? (message as Record<string, unknown>) : {};
  if (!isText(fields.type) || !allowed(kind, fields.type)) {
    console.warn(`p2pass: refused a message from the ${kind}`);
    return;
  }
  if (kind === "content") {
    if (fields.type === "RegisterFrame") {
      registry.register(sender);
    }
    // PageState and Captured: the pending save (Task 14).
    return;
  }
  const call = popupCall(fields);
  if (call === null) {
    return;
  }
  call.then(sendResponse, () => {
    console.error("p2pass: a popup request failed");
    sendResponse(undefined);
  });
  // The answer comes later through sendResponse.
  return true;
});
