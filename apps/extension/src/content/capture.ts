// Captures a login at a user's submit (design 2026-11-19 §7.4 step 1). Only a user action counts:
// a trusted `click` on a submit button of a login form, or a trusted `keydown` of Enter in a field
// of it, with a non-empty password. For a login without a `<form>` element, the submit button is a
// control of the group inside its container, and the field is a field inside that container
// (`isFormlessControl` and `formlessContainer` in `detect.ts`). A `submit` event is not used:
// `form.requestSubmit()` from a page script makes a trusted one without a user. The values are
// read at that moment. The page gets no answer about a capture.
//
// A press of Enter also makes Chrome click the form's submit button (a trusted click); the limit of
// one capture per second keeps that to one capture.

import type { Captured } from "../shared/internal.ts";
import { capturedUsername, isFormlessControl, loginFormOf, type LoginForm } from "./detect.ts";

/** At most one capture in this time, in ms (one frame: one content script). */
const CAPTURE_INTERVAL_MS = 1000;

/** The login group without a `<form>` whose container holds `element`, or null. */
function formlessLoginAround(element: Element): LoginForm | null {
  const login = loginFormOf(document, null);
  return login !== null && login.container.contains(element) ? login : null;
}

/**
 * The login form that a click on `target` submits, or null. In a `<form>`: a submit button of it
 * (a `button` of type submit, an `input` of type submit or image). Without a `<form>`: a control
 * of the group (`isFormlessControl`) inside the group's container.
 */
function clickedLogin(target: EventTarget | null): LoginForm | null {
  if (!(target instanceof Element)) {
    return null;
  }
  const control = target.closest("button, input, [role=button]");
  if (control === null) {
    return null;
  }
  const owned = control instanceof HTMLButtonElement || control instanceof HTMLInputElement;
  if (owned && control.form !== null) {
    const image = control instanceof HTMLInputElement && control.type === "image";
    return control.type === "submit" || image ? loginFormOf(document, control.form) : null;
  }
  return isFormlessControl(control) ? formlessLoginAround(control) : null;
}

/** The login form of an Enter in `target`: the form of the field, or, without one, the group
 * whose container holds the field. */
function enteredLogin(target: EventTarget | null): LoginForm | null {
  if (!(target instanceof HTMLInputElement)) {
    return null;
  }
  return target.form !== null ? loginFormOf(document, target.form) : formlessLoginAround(target);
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
    username: capturedUsername(document, form),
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

  function capture(login: LoginForm | null): void {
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
        capture(clickedLogin(event.target));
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
        capture(enteredLogin(event.target));
      } catch {
        // Nothing of a capture reaches the page.
      }
    },
    { capture: true, passive: true },
  );
}
