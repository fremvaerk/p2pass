// The content script of each http and https frame (design 2026-11-19 §6.1, §7.2 step 3, §7.4
// steps 1 and 2). It sends `RegisterFrame`, `PageState` and `Captured` to the background, each on
// a new port (`CONTENT_PORT`, `shared/internal.ts`), so that no extension page but the background
// receives them; it takes `Probe`, `Fill` and `ReportPageState` only from this extension. It has no
// channel for the page: no page script can call it or send it a command. Each handler catches its
// own errors, so that nothing of this script throws into the page. No value of a field is ever
// logged.

import { CONTENT_PORT, type ContentMessage } from "../shared/internal.ts";
import { installCapture } from "./capture.ts";
import { findLoginForm } from "./detect.ts";
import { fillForm } from "./fill.ts";
import { installPageState, watchPage } from "./pagestate.ts";

/** Sends `message` on a new port. A port after a worker stop or a back/forward cache entry is
 * closed, so each message has its own, and Chrome sets the sender (frame, document, lifecycle) at
 * this connect. The background closes the port after the message: a close from this side could
 * drop the message while Chrome still starts the worker. */
function send(message: ContentMessage): void {
  try {
    const port = chrome.runtime.connect({ name: CONTENT_PORT });
    // Chrome sets `lastError` when nobody took the port; it is read so that Chrome does not
    // report it.
    port.onDisconnect.addListener(() => void chrome.runtime.lastError);
    port.postMessage(message);
  } catch {
    // The extension was reloaded or removed (`connect` throws), or the port is closed already:
    // this message is lost, and the next one gets a new port.
  }
}

function guard(fn: () => void): void {
  try {
    fn();
  } catch {
    // Nothing of this script reaches the page.
  }
}

/** Sends `PageState` now, also when it did not change (set by `installPageState`). */
let reportPageState: () => void = () => {};

function hasLoginForm(): boolean {
  return findLoginForm(document) !== null;
}

/** `Probe`: register when this frame has a login form (the background collects the frames again
 * at each probe). `Fill`: find the form again, then fill it. `ReportPageState`: send the page
 * state now. */
function onMessage(message: unknown, sender: chrome.runtime.MessageSender): void {
  guard(() => {
    if (sender.id !== chrome.runtime.id || typeof message !== "object" || message === null) {
      return;
    }
    const fields = message as Record<string, unknown>;
    if (fields.type === "Probe") {
      if (hasLoginForm()) {
        send({ type: "RegisterFrame" });
      }
    } else if (fields.type === "Fill") {
      const { username, password } = fields;
      const form = findLoginForm(document);
      if (form !== null && typeof username === "string" && typeof password === "string") {
        fillForm(form, username, password);
      }
    } else if (fields.type === "ReportPageState") {
      reportPageState();
    }
  });
}

/** Registers this frame once on its own: now when it has a login form, else when one first
 * appears. */
function registerOnce(): void {
  if (hasLoginForm()) {
    send({ type: "RegisterFrame" });
    return;
  }
  const stop = watchPage(() => {
    if (hasLoginForm()) {
      stop();
      send({ type: "RegisterFrame" });
    }
  });
}

/** Set in the frame by the first content script of this extension that starts. The background
 * also puts the script into the open tabs at an install or a reload (`background/inject.ts`), so a
 * frame can get it twice; the second copy finds the marker and does nothing. The marker is in the
 * extension's isolated world, which no page script can reach. The script of the extension before a
 * reload has its own world, so its marker never stops a new script. */
const STARTED = Symbol.for("p2pass.content");

/** Only an http or https frame, as the manifest's matches: the background's injection into all
 * frames of a tab could also reach an `about:blank` frame. */
function isWebFrame(): boolean {
  return location.protocol === "https:" || location.protocol === "http:";
}

function start(): void {
  guard(() => chrome.runtime.onMessage.addListener(onMessage));
  guard(registerOnce);
  guard(() => {
    reportPageState = installPageState((state) =>
      send({ type: "PageState", has_password_field: state.has_password_field }),
    );
  });
  guard(() => installCapture(send, () => performance.now()));
}

guard(() => {
  const world = globalThis as unknown as Record<symbol, unknown>;
  if (isWebFrame() && world[STARTED] !== true) {
    world[STARTED] = true;
    start();
  }
});
