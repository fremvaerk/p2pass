// The background service worker: the only part that talks to the native host (design 2026-11-19
// §6.1). It takes a message only from a context that may send it (`contexts.ts`): the popup's with
// `chrome.runtime.onMessage`, a content script's only on a `CONTENT_PORT` port, one message for
// each port. A refused message gets no answer, and its content is never logged; no log line holds
// a password, a token or a frame of the desktop. It also keeps the pending saves (design §7.4,
// `pending.ts`).

import { CONTENT_PORT, type PopupMessage, type ReportPageState } from "../shared/internal.ts";
import { HOST_NAME } from "../shared/protocol.ts";
import { type PendingAccess, PopupApi } from "./api.ts";
import { allowed, classifySender } from "./contexts.ts";
import { injectOpenTabs, injectsOn } from "./inject.ts";
import {
  type Pending,
  type PendingState,
  type ReportSender,
  advance,
  badgeTabs,
  emptyState,
  nextDecision,
  onCapture,
  onLocked,
  onPageState,
  onPortClosed,
  onTabClosed,
} from "./pending.ts";
import { HostPort } from "./port.ts";
import { FrameRegistry } from "./registry.ts";
import { initTokenStorage } from "./token.ts";

const ownId = chrome.runtime.id;
const popupUrl = chrome.runtime.getURL("popup.html");

/** The key of the pending saves in `chrome.storage.session`: memory only, kept over a service
 * worker restart, and not readable by content scripts (the area's default access level). The
 * captured passwords are in it; they never go to `chrome.storage.local`. */
const PENDING_KEY = "pending";
/** The alarm that runs the expiry of the pending saves while there are some. */
const EXPIRY_ALARM = "pending-expiry";
const BADGE_COLOR = "#0E7C66";
/** The longest captured username, password or current password, in UTF-8 bytes. A longer value
 * is refused, not cut: with it, a check could pass the desktop's frame limit, and the pending
 * saves could fill `chrome.storage.session`. */
const CAPTURED_LIMIT = 4096;
const encoder = new TextEncoder();

// Before any read or write of the token (each token function also waits for it).
initTokenStorage().catch(() => {
  console.error("p2pass: the token storage is not limited to trusted contexts; no token is used");
});

/** The pending saves as they are stored; `null` until the first use reads them. */
let pendingState: PendingState | null = null;
/** The uses of the pending saves run one at a time, in this order. */
let pendingQueue: Promise<unknown> = Promise.resolve();
let decisionTimer: ReturnType<typeof setTimeout> | undefined;
/** Whether the expiry alarm is set; `null` at the worker's start. */
let alarmOn: boolean | null = null;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPendingState(value: unknown): value is PendingState {
  return isRecord(value) && isRecord(value.pending) && isRecord(value.frames);
}

/** Each use first runs the decision and the expiry from the stored times, so that a stopped
 * worker cannot skip them (design §7.4 step 2). */
const pending: PendingAccess = {
  update(change = (state) => state) {
    const run = pendingQueue.then(async () => {
      if (pendingState === null) {
        const stored = (await chrome.storage.session.get(PENDING_KEY))[PENDING_KEY];
        pendingState = isPendingState(stored) ? stored : emptyState();
      }
      const before = pendingState;
      const now = Date.now();
      const advanced = advance(before, now);
      const after = change(advanced.state, now);
      pendingState = after;
      afterPendingChange(before, after, advanced.ready);
      if (after !== before) {
        try {
          await chrome.storage.session.set({ [PENDING_KEY]: after });
        } catch {
          console.error("p2pass: the pending saves could not be stored");
          // No older copy may stay: after a restart it would come back.
          await chrome.storage.session.remove(PENDING_KEY).catch(() => {});
        }
      }
      return after;
    });
    pendingQueue = run.catch(() => {
      console.error("p2pass: a use of the pending saves failed");
    });
    return run;
  },
};

/** A use of the pending saves whose result nobody waits for (its error is logged once). */
function updatePending(change?: (state: PendingState, now: number) => PendingState): void {
  pending.update(change).catch(() => {});
}

function afterPendingChange(before: PendingState, after: PendingState, ready: Pending[]): void {
  if (ready.length > 0) {
    // First, so that the badges below leave out a check that runs now (ruling R19). It never
    // opens the port: with a closed port, the check waits for the popup.
    api.checkPending(ready.map((pending) => pending.id)).catch(() => {});
  }
  showBadges(before, after);
  scheduleDecision(after);
  keepExpiryAlarm(Object.keys(after.pending).length > 0);
}

/** The tabs whose badge this worker set. */
let badged = new Set<number>();

/** The badge of each tab with a decided pending save (new, changed, or its check waits: not one
 * that runs now), set again at each use, so that a badge that the tab lost comes back; the badge
 * of any other tab that had one is cleared. */
function showBadges(before: PendingState, after: PendingState): void {
  const tabs = new Set(badgeTabs(after, api.checking()));
  for (const tabId of tabs) {
    chrome.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLOR }).catch(() => {});
    chrome.action.setBadgeText({ tabId, text: "1" }).catch(() => {});
  }
  // `badgeTabs(before)` counts the running checks too, and `badged` is empty after a restart:
  // together they clear every badge that this or an earlier worker set.
  for (const tabId of new Set([...badged, ...badgeTabs(before)])) {
    if (!tabs.has(tabId)) {
      chrome.action.setBadgeText({ tabId, text: "" }).catch(() => {});
    }
  }
  badged = tabs;
}

/** A timer for the next decision. If the worker stops first, the next use decides. */
function scheduleDecision(state: PendingState): void {
  clearTimeout(decisionTimer);
  decisionTimer = undefined;
  const at = nextDecision(state);
  if (at !== null) {
    decisionTimer = setTimeout(() => updatePending(), Math.max(0, at - Date.now()));
  }
}

/** The expiry alarm, every minute while there is a pending save. A second `create` would start
 * its period again, so it is created only when it is not there. */
function keepExpiryAlarm(needed: boolean): void {
  if (needed === alarmOn) {
    return;
  }
  alarmOn = needed;
  const done = needed
    ? chrome.alarms.get(EXPIRY_ALARM).then((alarm) =>
        alarm === undefined
          ? chrome.alarms.create(EXPIRY_ALARM, { periodInMinutes: 1 })
          : undefined,
      )
    : chrome.alarms.clear(EXPIRY_ALARM);
  done.catch(() => console.error("p2pass: the expiry alarm could not be changed"));
}

const port = new HostPort(() => {
  const native = chrome.runtime.connectNative(HOST_NAME);
  // Reads the error of a host that did not start or exited, so that Chrome does not report it as
  // unchecked. The port closes either way.
  native.onDisconnect.addListener(() => void chrome.runtime.lastError);
  return native;
});
// Each close (the app quit, a frame that did not parse, a `ProtocolError`, a close by the
// background): every pending save is dropped (design §7.4 step 2).
port.onClose(() => updatePending(onPortClosed));
const registry = new FrameRegistry((tabId, message) => chrome.tabs.sendMessage(tabId, message));
const api = new PopupApi({
  port,
  registry,
  pending,
  deliver: (tabId, message, options) => chrome.tabs.sendMessage(tabId, message, options),
  notify: () => {
    // No popup open: nobody receives it.
    chrome.runtime.sendMessage({ type: "Refresh" }).catch(() => {});
  },
  // A check started or ended: the badges of the current state again.
  checksChanged: () => {
    if (pendingState !== null) {
      showBadges(pendingState, pendingState);
    }
  },
});

function isText(value: unknown): value is string {
  return typeof value === "string";
}

/** A captured value: a text of at most `CAPTURED_LIMIT` UTF-8 bytes. */
function isCapturedText(value: unknown): value is string {
  return isText(value) && encoder.encode(value).length <= CAPTURED_LIMIT;
}

port.onPush((push) => {
  if (push.type === "Locked") {
    updatePending(onLocked);
  }
});

/** The api call of a popup message; `null` when its fields are not those of its type. */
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
    case "PopupSave":
      return isText(message.id) && isText(message.vaultId) && isText(message.username)
        ? api.save(message.id, message.vaultId, message.username)
        : null;
    case "PopupUpdate":
      return isText(message.id) && isText(message.ref) ? api.update(message.id, message.ref) : null;
    case "PopupNotNow":
      return isText(message.id) ? api.notNow(message.id) : null;
    default:
      return null;
  }
}

/** A content script's message. The frame (tab, frame, document, origin, lifecycle) comes from
 * the sender that Chrome set for its port, never from the message (design §6.1). */
function onContent(
  type: string,
  fields: Record<string, unknown>,
  sender: chrome.runtime.MessageSender,
): void {
  if (type === "RegisterFrame") {
    registry.register(sender);
    return;
  }
  const tabId = sender.tab?.id;
  const { frameId, documentId, origin } = sender;
  if (
    typeof tabId !== "number" ||
    tabId < 0 ||
    typeof frameId !== "number" ||
    typeof documentId !== "string" ||
    typeof origin !== "string"
  ) {
    return;
  }
  if (type === "PageState") {
    const visible = fields.has_password_field;
    if (typeof visible === "boolean") {
      const active = sender.documentLifecycle === "active";
      onPageStateReport(tabId, { documentId, frameId, active }, visible);
    }
  } else if (type === "Captured") {
    const { username, password, current_password } = fields;
    if (
      isCapturedText(username) &&
      isCapturedText(password) &&
      password !== "" &&
      (current_password === null || isCapturedText(current_password))
    ) {
      const values = { username, password, current_password };
      const frame = { origin, documentId, frameId };
      updatePending((state, now) => onCapture(state, tabId, values, frame, now));
    }
  }
}

/** A frame's page state report. After a new top document, every frame of the tab is asked to
 * report again (all frames: no frame id), so that a frame of the new page that reported before
 * the top frame counts again (ruling R15). */
function onPageStateReport(tabId: number, frame: ReportSender, visible: boolean): void {
  let askFrames = false;
  pending
    .update((state, now) => {
      const result = onPageState(state, tabId, frame, visible, now);
      askFrames = result.askFrames;
      return result.state;
    })
    .then(() => {
      if (askFrames) {
        const ask: ReportPageState = { type: "ReportPageState" };
        return chrome.tabs.sendMessage(tabId, ask);
      }
    })
    .catch(() => {});
}

// Registered at the top level, so that a message that starts the worker finds it. Only the
// popup's messages come this way.
chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  const kind = classifySender(sender, ownId, popupUrl);
  if (kind === null) {
    console.warn("p2pass: refused a message from an unknown sender");
    return;
  }
  const fields: Record<string, unknown> =
    typeof message === "object" && message !== null ? (message as Record<string, unknown>) : {};
  // A content script sends only on its port: a runtime message would also reach the popup.
  if (kind !== "popup" || !isText(fields.type) || !allowed(kind, fields.type)) {
    console.warn(`p2pass: refused a message from the ${kind}`);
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

// A content script's port: one message, then the background closes it. Registered at the top
// level, so that a port that starts the worker finds it. The sender is the one that Chrome set at
// the connect; the port of any other context or name is closed at once.
chrome.runtime.onConnect.addListener((port) => {
  const sender = port.sender;
  const kind = sender === undefined ? null : classifySender(sender, ownId, popupUrl);
  if (sender === undefined || kind !== "content" || port.name !== CONTENT_PORT) {
    console.warn(`p2pass: refused a port from the ${kind ?? "unknown sender"}`);
    port.disconnect();
    return;
  }
  let taken = false;
  port.onMessage.addListener((message: unknown) => {
    if (taken) {
      return;
    }
    taken = true;
    // After this task, so that each listener of the message gets it first.
    setTimeout(() => port.disconnect(), 0);
    const fields = isRecord(message) ? message : {};
    if (!isText(fields.type) || !allowed(kind, fields.type)) {
      console.warn(`p2pass: refused a message from the ${kind}`);
      return;
    }
    onContent(fields.type, fields, sender);
  });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  updatePending((state) => onTabClosed(state, tabId));
});

chrome.runtime.onInstalled.addListener((details) => {
  if (injectsOn(details.reason)) {
    injectOpenTabs().catch(() => {});
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== EXPIRY_ALARM) {
    return;
  }
  pending
    .update()
    .then((state) => {
      if (Object.keys(state.pending).length === 0) {
        // An alarm that is left from a quick change of `alarmOn`.
        alarmOn = false;
        return chrome.alarms.clear(EXPIRY_ALARM);
      }
    })
    .catch(() => {});
});

// At the worker's start: the decisions and expiries that came while it was stopped.
updatePending();
