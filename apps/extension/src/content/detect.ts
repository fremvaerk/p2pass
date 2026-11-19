// Finds the login form of a document (design 2026-11-19 §6.1, §7.4 step 1). A field counts only
// when it is visible, so that a hidden form, or a hidden field that catches bots, is never filled
// and never captured.
//
// A login form is the fields of one `<form>` element, or the fields outside any `<form>` (a login
// form without the element) as one group. It has a visible password field, or, for the first step
// of a multi-step login, a visible field marked `autocomplete="username"`.

export type LoginForm = {
  /** The username field, when the form has one. */
  username?: HTMLInputElement;
  /** The visible password fields in document order: none for the username step of a multi-step
   * login, 2 or 3 for a change-password form. */
  passwords: HTMLInputElement[];
  /** The `<form>` element, or the body for the fields outside any form. */
  container: Element;
};

/** The types of a field marked `autocomplete="username"` that count. */
const MARKED_TYPES = new Set(["text", "email", "tel"]);
/** The types of the nearest field before the first password field that count. */
const NEAREST_TYPES = new Set(["text", "email"]);

/** Visible: a box of non-zero size, no `hidden` attribute, not `display: none` and not
 * `visibility: hidden` (the computed style, so also from a parent). */
function isVisible(field: HTMLElement): boolean {
  if (field.hasAttribute("hidden")) {
    return false;
  }
  const box = field.getBoundingClientRect();
  if (box.width <= 0 || box.height <= 0) {
    return false;
  }
  const style = getComputedStyle(field);
  return style.display !== "none" && style.visibility !== "hidden" && style.visibility !== "collapse";
}

function isVisiblePassword(field: HTMLInputElement): boolean {
  return field.type === "password" && isVisible(field);
}

/** A field with the token `username` in its `autocomplete` attribute. */
function isMarkedUsername(field: HTMLInputElement): boolean {
  if (!MARKED_TYPES.has(field.type)) {
    return false;
  }
  const tokens = (field.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);
  return tokens.includes("username");
}

/** The input fields of `form`, or of no form when `form` is null, in document order. */
function inputsOf(doc: Document, form: HTMLFormElement | null): HTMLInputElement[] {
  const fields: Iterable<Element> = form === null ? doc.getElementsByTagName("input") : form.elements;
  const inputs: HTMLInputElement[] = [];
  for (const field of fields) {
    if (field instanceof HTMLInputElement && field.form === form) {
      inputs.push(field);
    }
  }
  return inputs;
}

/**
 * The login form of the fields of `form` (of the fields outside any form when `form` is null), or
 * null when they make none. The username (design §7.4 step 1) is the visible field marked
 * `autocomplete="username"`, else the nearest visible text or email field before the first
 * password field, else none.
 */
export function loginFormOf(doc: Document, form: HTMLFormElement | null): LoginForm | null {
  const fields = inputsOf(doc, form).filter((field) => isVisible(field));
  const passwords = fields.filter((field) => field.type === "password");
  const container = form ?? doc.body ?? doc.documentElement;
  let username = fields.find(isMarkedUsername);
  if (passwords.length === 0) {
    return username === undefined ? null : { username, passwords, container };
  }
  if (username === undefined) {
    const before = fields.slice(0, fields.indexOf(passwords[0]));
    username = before.findLast((field) => NEAREST_TYPES.has(field.type));
  }
  return username === undefined ? { passwords, container } : { username, passwords, container };
}

/**
 * The login form of `root`: the form of the first visible password field, else the form of the
 * first visible field marked `autocomplete="username"`, else null.
 */
export function findLoginForm(root: Document): LoginForm | null {
  const inputs = Array.from(root.getElementsByTagName("input"));
  const field = inputs.find(isVisiblePassword) ?? inputs.find((f) => isMarkedUsername(f) && isVisible(f));
  return field === undefined ? null : loginFormOf(root, field.form);
}

/** Whether `root` shows a visible password field (design §7.4 step 2). */
export function hasVisiblePasswordField(root: Document): boolean {
  return Array.from(root.getElementsByTagName("input")).some(isVisiblePassword);
}
