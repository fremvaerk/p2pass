// The content script of each http and https frame (design 2026-11-19 §6.1, §7.2 step 3, §7.4
// steps 1 and 2). It sends `RegisterFrame`, `PageState` and `Captured` to the background, and takes
// `Probe` and `Fill` only from this extension. It has no channel for the page: no page script can
// call it or send it a command. Each handler catches its own errors, so that nothing of this script
// throws into the page. No value of a field is ever logged.

import type { ContentMessage } from "../shared/internal.ts";
import { installCapture } from "./capture.ts";
import { findLoginForm } from "./detect.ts";
import { fillForm } from "./fill.ts";
import { installPageState, watchPage } from "./pagestate.ts";

function send(message: ContentMessage): void {
  try {
    // Rejects when nobody receives the message (no background listener).
    chrome.runtime.sendMessage(message).catch(() => {});
  } catch {
    // The extension was reloaded or removed: this script has nobody to send to.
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

guard(() => chrome.runtime.onMessage.addListener(onMessage));
guard(registerOnce);
guard(() => {
  reportPageState = installPageState((state) =>
    send({ type: "PageState", has_password_field: state.has_password_field }),
  );
});
guard(() => installCapture(send, () => performance.now()));
