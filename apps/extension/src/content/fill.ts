// Fills a login form (design 2026-11-19 §7.2 step 3): the username field and the password field,
// whichever of the two the form has, so a multi-step login fills one step. A value arrives as a
// typed value does: set through the `HTMLInputElement.prototype` setter, which a page framework
// that tracks the field's own `value` property (React) does not see, then the `input` and
// `change` events, which it does see.

import type { LoginForm } from "./detect.ts";

function setValue(field: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  if (setter === undefined) {
    return;
  }
  setter.call(field, value);
  field.dispatchEvent(new Event("input", { bubbles: true }));
  field.dispatchEvent(new Event("change", { bubbles: true }));
}

/**
 * Sets the username into the form's username field and the password into its first password
 * field (in a change-password form, the current password), each only when the field exists. An
 * empty username is not written, so that an account without one keeps what the user typed.
 */
export function fillForm(form: LoginForm, username: string, password: string): void {
  if (form.username !== undefined && username !== "") {
    setValue(form.username, username);
  }
  const field = form.passwords[0];
  if (field !== undefined) {
    setValue(field, password);
  }
}
