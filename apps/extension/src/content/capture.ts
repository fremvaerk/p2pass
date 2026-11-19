// Captures a login at a user's submit (design 2026-11-19 §7.4 step 1). Only a user action counts:
// a trusted `click` on a submit button of a login form, or a trusted `keydown` of Enter in a field
// of it, with a non-empty password. A `submit` event is not used: `form.requestSubmit()` from a
// page script makes a trusted one without a user. The values are read at that moment. The page
// gets no answer about a capture.
//
// A press of Enter also makes Chrome click the form's submit button (a trusted click); the limit of
// one capture per second keeps that to one capture.

import type { Captured } from "../shared/internal.ts";
import { loginFormOf, type LoginForm } from "./detect.ts";

/** At most one capture in this time, in ms (one frame: one content script). */
const CAPTURE_INTERVAL_MS = 1000;

/**
 * The form whose fields a click on `target` submits: `undefined` when it is no submit button. In
 * a `<form>`, only a submit button counts. Outside any form (a login form without the element),
 * any button counts, and the form is `null`: the fields outside any form.
 */
function submittedForm(target: EventTarget | null): HTMLFormElement | null | undefined {
  if (!(target instanceof Element)) {
    return undefined;
  }
  const button = target.closest("button, input, [role=button]");
  if (button instanceof HTMLButtonElement) {
    return button.form === null || button.type === "submit" ? button.form : undefined;
  }
  if (button instanceof HTMLInputElement) {
    if (button.type === "submit" || button.type === "image") {
      return button.form;
    }
    return button.type === "button" && button.form === null ? null : undefined;
  }
  // An element with the role of a button, outside any form.
  return button !== null && button.closest("form") === null ? null : undefined;
}

/** The capture of a login form, or null when its password (the last password field) is empty. */
function captureOf(form: LoginForm): Captured | null {
  const values = form.passwords.map((field) => field.value);
  const password = values.at(-1);
  if (password === undefined || password === "") {
    return null;
  }
  // A change-password form: the first field is the current password when it differs.
  const first = values[0];
  return {
    type: "Captured",
    username: form.username?.value.trim() ?? "",
    password,
    current_password: values.length > 1 && first !== password ? first : null,
  };
}

/**
 * Listens, in the capture phase, for a user's submit of a login form, and sends its values to
 * `send`, at most once per `CAPTURE_INTERVAL_MS` of `now` (in ms).
 */
export function installCapture(send: (captured: Captured) => void, now: () => number): void {
  let last: number | undefined;

  function capture(form: HTMLFormElement | null): void {
    const login = loginFormOf(document, form);
    const captured = login === null ? null : captureOf(login);
    if (captured === null) {
      return;
    }
    const time = now();
    if (last !== undefined && time - last < CAPTURE_INTERVAL_MS) {
      return;
    }
    last = time;
    send(captured);
  }

  window.addEventListener(
    "click",
    (event) => {
      try {
        if (!event.isTrusted) {
          return;
        }
        const form = submittedForm(event.target);
        if (form !== undefined) {
          capture(form);
        }
      } catch {
        // Nothing of a capture reaches the page.
      }
    },
    { capture: true, passive: true },
  );
  window.addEventListener(
    "keydown",
    (event) => {
      try {
        if (!event.isTrusted || event.key !== "Enter" || event.isComposing) {
          return;
        }
        if (event.target instanceof HTMLInputElement) {
          capture(event.target.form);
        }
      } catch {
        // Nothing of a capture reaches the page.
      }
    },
    { capture: true, passive: true },
  );
}
