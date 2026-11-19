// Finds the login form of a document (design 2026-11-19 §6.1, §7.4 step 1). A field counts only
// when it is visible, so that a hidden form, or a hidden field that catches bots, is never filled
// and never captured. (One exception, for the capture only: `capturedUsername`.)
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
  /** The `<form>` element; for a group without a form, the nearest element that holds its fields
   * and a control of it (`formlessContainer`). */
  container: Element;
};

/** The types of a field marked `autocomplete="username"` that count. */
const MARKED_TYPES = new Set(["text", "email", "tel"]);
/** The same for the hidden username field of a capture. */
const HIDDEN_USERNAME_TYPES = new Set(["text", "email", "tel", "hidden"]);
/** The types of the nearest field before the first password field that count. */
const NEAREST_TYPES = new Set(["text", "email"]);
/** The elements that can be a control of a group without a form (`isFormlessControl`). */
const CONTROLS = "button, input, [role=button]";

/** The inputs that had `type="password"` at a check. A "Show password" control changes the type of
 * such a field to text; it stays a password field (while it is visible, as any field). */
const passwordFields = new WeakSet<HTMLInputElement>();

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
  return (
    style.display !== "none" && style.visibility !== "hidden" && style.visibility !== "collapse"
  );
}

/** A password field: `type="password"` now (recorded), or at an earlier check. */
function isPasswordField(field: HTMLInputElement): boolean {
  if (field.type === "password") {
    passwordFields.add(field);
    return true;
  }
  return passwordFields.has(field);
}

function isVisiblePassword(field: HTMLInputElement): boolean {
  return isPasswordField(field) && isVisible(field);
}

/** The token `username` in the field's `autocomplete` attribute. */
function hasUsernameToken(field: HTMLInputElement): boolean {
  return (field.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).includes("username");
}

/** A visible field of type text, email or tel marked `autocomplete="username"`. */
function isMarkedUsername(field: HTMLInputElement): boolean {
  return (
    MARKED_TYPES.has(field.type) &&
    !isPasswordField(field) &&
    hasUsernameToken(field) &&
    isVisible(field)
  );
}

/** The input fields of `form`, or of no form when `form` is null, in document order. */
function inputsOf(doc: Document, form: HTMLFormElement | null): HTMLInputElement[] {
  const fields: Iterable<Element> =
    form === null ? doc.getElementsByTagName("input") : form.elements;
  const inputs: HTMLInputElement[] = [];
  for (const field of fields) {
    if (field instanceof HTMLInputElement && field.form === form) {
      inputs.push(field);
    }
  }
  return inputs;
}

/**
 * A control of a login group without a `<form>` element (design §7.4 step 1: there, "form" is
 * the group that the detection finds): a `button` that is not of type reset, an `input` of type
 * submit, image or button, or an element with the role button; outside any form, and not a toggle
 * (an `aria-pressed` or `aria-expanded` attribute, as a "Show password" or a menu button has). A
 * click on it submits the group only when it is inside the group's container. The text of a
 * control is not read: a "Cancel" inside the container counts.
 */
export function isFormlessControl(element: Element): boolean {
  if (element.hasAttribute("aria-pressed") || element.hasAttribute("aria-expanded")) {
    return false;
  }
  if (element instanceof HTMLButtonElement) {
    return element.form === null && element.type !== "reset";
  }
  if (element instanceof HTMLInputElement) {
    return element.form === null && ["submit", "image", "button"].includes(element.type);
  }
  return element.matches("[role=button]") && element.closest("form") === null;
}

/**
 * The container of a login group without a `<form>`: the nearest element that holds all of
 * `fields` and also a control of the group (`isFormlessControl`); the body when no element does.
 */
function formlessContainer(doc: Document, fields: HTMLInputElement[]): Element {
  let common: Element = fields[0];
  for (const field of fields) {
    while (!common.contains(field) && common.parentElement !== null) {
      common = common.parentElement;
    }
  }
  for (let element: Element | null = common; element !== null; element = element.parentElement) {
    if (Array.from(element.querySelectorAll(CONTROLS)).some(isFormlessControl)) {
      return element;
    }
  }
  return doc.body ?? doc.documentElement;
}

/** The inputs of a login form's group: of its `<form>`, or, without one, inside its container. */
function groupInputs(
  doc: Document,
  form: HTMLFormElement | null,
  container: Element,
): HTMLInputElement[] {
  const inputs = inputsOf(doc, form);
  return form === null ? inputs.filter((field) => container.contains(field)) : inputs;
}

/**
 * The login form of the fields of `form` (of the fields outside any form when `form` is null), or
 * null when they make none. The username (design §7.4 step 1) is the visible field marked
 * `autocomplete="username"`, else the nearest visible text or email field before the first
 * password field, else none. Without a form, the group is the visible password fields and the
 * marked username field outside any form, and its container is `formlessContainer` of them; the
 * nearest field is looked for only inside that container.
 */
export function loginFormOf(doc: Document, form: HTMLFormElement | null): LoginForm | null {
  const inputs = inputsOf(doc, form);
  const passwords = inputs.filter(isVisiblePassword);
  const marked = inputs.find(isMarkedUsername);
  if (passwords.length === 0) {
    return marked === undefined
      ? null
      : { username: marked, passwords, container: form ?? formlessContainer(doc, [marked]) };
  }
  const groupFields = marked === undefined ? passwords : [marked, ...passwords];
  const container = form ?? formlessContainer(doc, groupFields);
  let username = marked;
  if (username === undefined) {
    const group = groupInputs(doc, form, container);
    const before = group.slice(0, group.indexOf(passwords[0]));
    username = before.findLast(
      (f) => NEAREST_TYPES.has(f.type) && !isPasswordField(f) && isVisible(f),
    );
  }
  return username === undefined ? { passwords, container } : { username, passwords, container };
}

/**
 * The login form of `root`: the form of the first visible password field, else the form of the
 * first visible field marked `autocomplete="username"`, else null.
 */
export function findLoginForm(root: Document): LoginForm | null {
  const inputs = Array.from(root.getElementsByTagName("input"));
  const field =
    inputs.filter(isPasswordField).find((f) => isVisible(f)) ?? inputs.find(isMarkedUsername);
  return field === undefined ? null : loginFormOf(root, field.form);
}

/**
 * The username of a capture of `login` (design §7.4 step 1), trimmed: the value of its username
 * field; else the first field of its group marked `autocomplete="username"` with a value, visible
 * or not (on the password step of a multi-step login, a site often keeps the username of the
 * first step in a hidden field); else empty. Only the capture reads such a hidden field: the
 * detection and the fill do not.
 */
export function capturedUsername(doc: Document, login: LoginForm): string {
  if (login.username !== undefined) {
    return login.username.value.trim();
  }
  const first = login.passwords[0];
  if (first === undefined) {
    return "";
  }
  const hidden = groupInputs(doc, first.form, login.container).find(
    (f) =>
      HIDDEN_USERNAME_TYPES.has(f.type) &&
      !isPasswordField(f) &&
      hasUsernameToken(f) &&
      f.value.trim() !== "",
  );
  return hidden?.value.trim() ?? "";
}

/** Whether `root` shows a visible password field (design §7.4 step 2). Each password field is
 * recorded, so that a shown password still counts. */
export function hasVisiblePasswordField(root: Document): boolean {
  const inputs = Array.from(root.getElementsByTagName("input"));
  return inputs.filter(isPasswordField).some((f) => isVisible(f));
}
