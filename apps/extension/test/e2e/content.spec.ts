// The content script (`dist/content.js`) in the fixture pages, without the extension: each frame
// gets a stand-in for `chrome.runtime` that records each message in this process, and the script
// runs after DOMContentLoaded, as with `"run_at": "document_idle"`. A test sends `Probe`, `Fill`
// and `ReportPageState` through the stand-in, as the background does with
// `chrome.tabs.sendMessage`.
//
// The content script sends each message on a new `chrome.runtime.connect` port named
// `p2pass-content` and never closes it itself (the background does). The fixture fails a test in
// which the script calls `chrome.runtime.sendMessage` (that message would also reach the popup),
// uses a port of another name, posts twice on one port or closes a port.
//
// No value of a field goes to the test output: a failed check names the fields, not their values.
import { existsSync, readFileSync } from "node:fs";

import { test as base, expect, type Frame, type Page } from "@playwright/test";

const CONTENT_JS = new URL("../../dist/content.js", import.meta.url);
if (!existsSync(CONTENT_JS)) {
  throw new Error("dist/content.js is missing: run `npm run build` first");
}
const CONTENT = readFileSync(CONTENT_JS, "utf8");

/** The stand-in for the `chrome.runtime` of a content script. `connect` gives a port whose
 * `postMessage` records the message with the port's number. Throw modes (`__p2passThrow`):
 * `"connect"`, `connect` throws at once (an extension context that is gone; each try is counted
 * in `__p2passConnects`); `"post"`, `postMessage` records, then throws (a port that is closed
 * already). `__p2passDeliver` calls the `onMessage` listeners. */
function shim() {
  const w = window as any;
  const listeners: ((message: unknown, sender: { id: string }, respond: () => void) => void)[] = [];
  let ports = 0;
  w.__p2passConnects = 0;
  const runtime = {
    id: "p2pass-test",
    lastError: undefined,
    connect(info?: { name?: string }) {
      w.__p2passConnects += 1;
      if (w.__p2passThrow === "connect") {
        throw new Error("Extension context invalidated.");
      }
      const name = info?.name ?? "";
      const id = ++ports;
      let posts = 0;
      return {
        name,
        onDisconnect: { addListener: () => {} },
        onMessage: { addListener: () => {} },
        postMessage(message: unknown) {
          posts += 1;
          w.__p2passRecord("port", { name, id, posts }, JSON.parse(JSON.stringify(message)), performance.now());
          if (w.__p2passThrow === "post") {
            throw new Error("Attempting to use a disconnected port object");
          }
        },
        disconnect() {
          w.__p2passRecord("disconnect", { name, id, posts: 0 }, null, performance.now());
        },
      };
    },
    sendMessage(message: unknown) {
      w.__p2passRecord("sendMessage", null, { type: (message as { type?: unknown })?.type }, performance.now());
      return Promise.reject(new Error("Could not establish connection. Receiving end does not exist."));
    },
    onMessage: { addListener: (fn: (typeof listeners)[number]) => listeners.push(fn) },
  };
  Object.defineProperty(window, "chrome", { value: { runtime }, configurable: true, writable: true });
  w.__p2passDeliver = (message: unknown, senderId: string = runtime.id) => {
    for (const fn of listeners) {
      fn(message, { id: senderId }, () => {});
    }
  };
}

// The manifest's content script runs only in http and https frames.
const INIT = `if (location.protocol === "https:" || location.protocol === "http:") {
(${shim.toString()})();
document.addEventListener("DOMContentLoaded", () => {
${CONTENT}
}, { once: true });
}`;

/** A message that the content script sent: its frame, its time, its port (a number for each
 * frame's ports, in the order of their connects) and the message. */
type Sent = { frameUrl: string; at: number; port: number; message: Record<string, any> };
type PortInfo = { name: string; id: number; posts: number };

const test = base.extend<{ sent: Sent[]; pageErrors: string[] }>({
  pageErrors: async ({ page }, use) => {
    const errors: string[] = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await use(errors);
    expect(errors, "errors in the page").toEqual([]);
  },
  // After `pageErrors`, so that an error of the first load is seen.
  sent: async ({ page, pageErrors: _ }, use) => {
    const sent: Sent[] = [];
    const misuse: string[] = [];
    await page.exposeBinding(
      "__p2passRecord",
      ({ frame }, via: string, port: PortInfo | null, message: Record<string, any> | null, at: number) => {
        if (via === "settle") {
          return;
        }
        if (via === "sendMessage") {
          misuse.push(`sendMessage of ${message?.type}`);
        } else if (via === "disconnect") {
          misuse.push(`a close of port ${port?.id} by the content script`);
        } else if (port?.name !== "p2pass-content") {
          misuse.push(`a port named ${JSON.stringify(port?.name)}`);
        } else if (port.posts !== 1) {
          misuse.push(`message ${port.posts} on port ${port.id}`);
        } else {
          sent.push({ frameUrl: frame.url(), at, port: port.id, message: message ?? {} });
        }
      },
    );
    await page.addInitScript({ content: INIT });
    await use(sent);
    expect(misuse, "messages that did not go on a new p2pass-content port").toEqual([]);
  },
});

function site(path: string, host = "a.example"): string {
  return host === "h.example"
    ? `http://${host}:${process.env.P2PASS_E2E_HTTP_PORT}/${path}`
    : `https://${host}:${process.env.P2PASS_E2E_HTTPS_PORT}/${path}`;
}

function ofType(sent: Sent[], type: string): Sent[] {
  return sent.filter((s) => s.message.type === type);
}

/** Returns when each message that `frame` sent before this call is in `sent`: the recorder calls
 * of a frame arrive in order. */
async function settle(frame: Page | Frame): Promise<void> {
  await frame.evaluate(() => (window as any).__p2passRecord("settle", null, null, 0));
}

/** A message from the background to the content script of `frame`. */
async function deliver(frame: Page | Frame, message: Record<string, unknown>, senderId?: string): Promise<void> {
  await frame.evaluate(([m, id]) => (window as any).__p2passDeliver(m, id ?? undefined), [message, senderId ?? null] as const);
}

/** The keys whose values in `actual` differ from `expected` (the values are not shown). */
function differing(actual: Record<string, unknown> | undefined, expected: Record<string, unknown>): string[] {
  if (actual === undefined) {
    return ["(no message)"];
  }
  const keys = new Set([...Object.keys(actual), ...Object.keys(expected)]);
  return [...keys].filter((key) => actual[key] !== expected[key]);
}

/** The selectors of the fields whose value differs from `expected` (the values are not shown). */
async function fieldsDiffering(frame: Page | Frame, expected: Record<string, string>): Promise<string[]> {
  const wrong: string[] = [];
  for (const [selector, value] of Object.entries(expected)) {
    if ((await frame.inputValue(selector)) !== value) {
      wrong.push(selector);
    }
  }
  return wrong;
}

/** Records the `input` and `change` events that bubble to the document, as `type:id`. */
async function recordFieldEvents(frame: Page | Frame): Promise<void> {
  await frame.evaluate(() => {
    const w = window as any;
    w.fieldEvents = [];
    for (const type of ["input", "change"]) {
      document.addEventListener(type, (event) => w.fieldEvents.push(`${type}:${(event.target as Element).id}`));
    }
  });
}

async function fieldEvents(frame: Page | Frame): Promise<string[]> {
  return frame.evaluate(() => (window as any).fieldEvents);
}

const FILL = { type: "Fill", username: "alice@example.com", password: "fill-pw-1" };

test("detects_login_and_username_rule", async ({ page, sent }) => {
  await page.goto(site("login.html"));
  await settle(page);
  // On its own once, at the load: the form is there.
  expect(ofType(sent, "RegisterFrame").length).toBe(1);

  await deliver(page, { type: "Probe" });
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(2);
  // A message from another sender is not taken.
  await deliver(page, { type: "Probe" }, "another-extension");
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(2);

  // The username is the field marked autocomplete="username", not the nearest text field.
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#user": FILL.username, "#team": "", "#pass": FILL.password })).toEqual([]);

  // Without the mark: the nearest text field before the password.
  await page.evaluate(() => {
    document.getElementById("user")!.removeAttribute("autocomplete");
    (document.getElementById("form") as HTMLFormElement).reset();
  });
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#user": "", "#team": FILL.username, "#pass": FILL.password })).toEqual([]);

  // The same on an http page.
  await page.goto(site("login.html", "h.example"));
  await deliver(page, { type: "Probe" });
  await settle(page);
  expect(ofType(sent, "RegisterFrame").filter((s) => s.frameUrl.startsWith("http://h.example:")).length).toBe(2);
});

test("hidden_password_is_not_a_form", async ({ page, sent }) => {
  // The password page of a multi-step login: its password field is its only field.
  await page.goto(site("two-step-pass.html"));
  const hows = ["hidden", "hidden with display set", "display:none", "visibility:hidden", "zero box", "hidden parent"];
  for (const how of hows) {
    await setPasswordHidden(page, how, true);
    const before = ofType(sent, "RegisterFrame").length;
    await deliver(page, { type: "Probe" });
    await settle(page);
    expect(ofType(sent, "RegisterFrame").length, `hidden by ${how}`).toBe(before);
    // Visible again: the same probe finds the form.
    await setPasswordHidden(page, how, false);
    await deliver(page, { type: "Probe" });
    await settle(page);
    expect(ofType(sent, "RegisterFrame").length, `visible after ${how}`).toBe(before + 1);
  }
});

/** Hides the field `#pass` in the way `how`, or shows it again. */
async function setPasswordHidden(page: Page, how: string, hidden: boolean): Promise<void> {
  await page.evaluate(
    ([how, hidden]) => {
      const field = document.getElementById("pass")!;
      if (how === "hidden") {
        field.hidden = hidden;
      } else if (how === "hidden with display set") {
        // The page's style shows the field; the attribute still hides it for the detection.
        field.hidden = hidden;
        field.style.display = hidden ? "inline-block" : "";
      } else if (how === "display:none") {
        field.style.display = hidden ? "none" : "";
      } else if (how === "visibility:hidden") {
        field.style.visibility = hidden ? "hidden" : "";
      } else if (how === "zero box") {
        field.style.cssText = hidden ? "width:0;height:0;padding:0;border:0" : "";
      } else {
        field.parentElement!.style.display = hidden ? "none" : "";
      }
    },
    [how, hidden] as const,
  );
}

test("fill_sets_values_page_sees_them", async ({ page, sent }) => {
  await page.goto(site("controlled.html"));
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(1);
  // A value set with `input.value = x` does not reach the page state (the page works as React).
  await page.evaluate(() => {
    const user = document.getElementById("user") as HTMLInputElement;
    user.value = "plain-set";
    user.dispatchEvent(new Event("input", { bubbles: true }));
    user.value = "";
  });
  expect(await page.evaluate(() => (window as any).pageState.user === "")).toBe(true);

  await recordFieldEvents(page);
  await deliver(page, FILL);
  const state = await page.evaluate(() => (window as any).pageState);
  expect(differing(state, { user: FILL.username, pass: FILL.password })).toEqual([]);
  expect(await fieldsDiffering(page, { "#user": FILL.username, "#pass": FILL.password })).toEqual([]);
  // Bubbling input and change events, for each field.
  expect(await fieldEvents(page)).toEqual(["input:user", "change:user", "input:pass", "change:pass"]);
});

test("fill_one_step", async ({ page, sent }) => {
  // Step 1: only a username field. It is a login form, and only it is filled.
  await page.goto(site("two-step-user.html"));
  await deliver(page, { type: "Probe" });
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(2);
  await recordFieldEvents(page);
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#user": FILL.username, "#search": "" })).toEqual([]);
  expect(await fieldEvents(page)).toEqual(["input:user", "change:user"]);
  // An account without a username keeps what the user typed.
  await deliver(page, { ...FILL, username: "" });
  expect(await fieldsDiffering(page, { "#user": FILL.username })).toEqual([]);
  expect(await fieldEvents(page)).toEqual(["input:user", "change:user"]);

  // Step 2: only a password field.
  await page.goto(site("two-step-pass.html"));
  await recordFieldEvents(page);
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#pass": FILL.password })).toEqual([]);
  expect(await fieldEvents(page)).toEqual(["input:pass", "change:pass"]);
});

test("late_form_registers", async ({ page, sent }) => {
  await page.goto(site("late-form.html"));
  await page.locator("#form").waitFor();
  const formAt = await page.evaluate(() => (window as any).formAddedAt as number);
  await expect.poll(() => ofType(sent, "RegisterFrame").length).toBe(1);
  // Sent on its own after the form appeared, not at the load.
  expect(ofType(sent, "RegisterFrame")[0].at).toBeGreaterThanOrEqual(formAt);

  // Only once: later changes of the page send no other RegisterFrame. The page state reports
  // show that the content script saw these changes.
  await expect.poll(() => ofType(sent, "PageState").map((s) => s.message.has_password_field)).toEqual([false, true]);
  await page.evaluate(() => ((document.getElementById("form") as HTMLFormElement).hidden = true));
  await expect.poll(() => ofType(sent, "PageState").length).toBe(3);
  await page.evaluate(() => ((document.getElementById("form") as HTMLFormElement).hidden = false));
  await expect.poll(() => ofType(sent, "PageState").length).toBe(4);
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(1);
});

test("capture_on_trusted_click_and_enter", async ({ page, sent }) => {
  // A click on the submit button.
  await page.goto(site("login.html"));
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "click-pw-1");
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(1);
  expect(
    differing(ofType(sent, "Captured")[0].message, {
      type: "Captured",
      username: "alice@example.com",
      password: "click-pw-1",
      current_password: null,
    }),
  ).toEqual([]);

  // Enter in a field. Chrome then also clicks the submit button (a trusted click): still one
  // capture.
  await page.goto(site("login.html"));
  await page.fill("#user", "bob@example.com");
  await page.fill("#pass", "enter-pw-2");
  await page.press("#pass", "Enter");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(2);
  expect(
    differing(ofType(sent, "Captured")[1].message, {
      type: "Captured",
      username: "bob@example.com",
      password: "enter-pw-2",
      current_password: null,
    }),
  ).toEqual([]);
  await settle(page);
  expect(ofType(sent, "Captured").length).toBe(2);

  // Enter in a form without a submit button: Chrome clicks nothing, the keydown alone captures.
  await page.goto(site("controlled.html"));
  await page.evaluate(() => document.getElementById("submit")!.remove());
  await page.fill("#user", "carol@example.com");
  await page.fill("#pass", "enter-pw-3");
  await page.press("#pass", "Enter");
  await expect.poll(() => ofType(sent, "Captured").length).toBe(3);
  expect(
    differing(ofType(sent, "Captured")[2].message, {
      type: "Captured",
      username: "carol@example.com",
      password: "enter-pw-3",
      current_password: null,
    }),
  ).toEqual([]);
});

test("no_capture_from_script", async ({ page, sent }) => {
  // The form of this page stays on the page at a submit.
  await page.goto(site("controlled.html"));
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "script-pw-1");
  await page.evaluate(() => {
    const form = document.getElementById("form") as HTMLFormElement;
    const pass = document.getElementById("pass") as HTMLInputElement;
    form.requestSubmit();
    (document.getElementById("submit") as HTMLButtonElement).click();
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    pass.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
  });
  // The page saw each of them (requestSubmit, the button's click, the dispatched submit event).
  await expect(page.locator("#submits")).toHaveText("3");
  await settle(page);
  expect(ofType(sent, "Captured").length).toBe(0);

  // A user's click on the same page is captured.
  await page.click("#submit");
  await expect.poll(() => ofType(sent, "Captured").length).toBe(1);
});

test("change_form_current_password", async ({ page, sent }) => {
  await page.goto(site("change.html"));
  // A fill writes the stored password only into the first field (the current password).
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#user": FILL.username, "#current": FILL.password, "#new": "", "#confirm": "" })).toEqual([]);
  await page.evaluate(() => (document.getElementById("form") as HTMLFormElement).reset());

  await page.fill("#user", "  carol  ");
  await page.fill("#current", "old-pw-1");
  await page.fill("#new", "new-pw-2");
  await page.fill("#confirm", "new-pw-2");
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(1);
  expect(
    differing(ofType(sent, "Captured")[0].message, {
      type: "Captured",
      username: "carol",
      password: "new-pw-2",
      current_password: "old-pw-1",
    }),
  ).toEqual([]);

  // No username field.
  await page.goto(site("change-nouser.html"));
  await page.fill("#current", "old-pw-1");
  await page.fill("#new", "new-pw-2");
  await page.fill("#confirm", "new-pw-2");
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(2);
  expect(
    differing(ofType(sent, "Captured")[1].message, {
      type: "Captured",
      username: "",
      password: "new-pw-2",
      current_password: "old-pw-1",
    }),
  ).toEqual([]);

  // The first field equals the last: no current password.
  await page.goto(site("change-nouser.html"));
  for (const field of ["#current", "#new", "#confirm"]) {
    await page.fill(field, "same-pw-3");
  }
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(3);
  expect(
    differing(ofType(sent, "Captured")[2].message, {
      type: "Captured",
      username: "",
      password: "same-pw-3",
      current_password: null,
    }),
  ).toEqual([]);
});

test("capture_rate_limit", async ({ page, sent }) => {
  // The form of this page stays on the page at a submit.
  await page.goto(site("controlled.html"));
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "rate-pw-1");
  await page.click("#submit");
  await page.waitForTimeout(200);
  await page.click("#submit");
  await expect(page.locator("#submits")).toHaveText("2");
  await settle(page);
  expect(ofType(sent, "Captured").length).toBe(1);

  // More than one second later: captured again.
  await page.waitForTimeout(1000);
  await page.click("#submit");
  await expect.poll(() => ofType(sent, "Captured").length).toBe(2);
});

test("page_state_reports_changes", async ({ page, sent }) => {
  const states = () => ofType(sent, "PageState").map((s) => s.message.has_password_field);
  await page.goto(site("spa-hide.html"));
  await expect.poll(states).toEqual([true]);
  // A change of the DOM that leaves the answer as it was sends nothing. (Its check runs within
  // the wait; a later run would only join the next check.)
  await page.evaluate(() => document.body.append(document.createElement("p")));
  await page.waitForTimeout(300);

  // The app hides the form after the submit, and shows it again after "Sign out".
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "spa-pw-1");
  await page.click("#submit");
  await expect.poll(states).toEqual([true, false]);
  await page.click("#sign-out");
  await expect.poll(states).toEqual([true, false, true]);

  // A narrow window hides the form with no change of the DOM.
  await page.setViewportSize({ width: 400, height: 720 });
  await expect.poll(states).toEqual([true, false, true, false]);
  await page.setViewportSize({ width: 1280, height: 720 });
  await expect.poll(states).toEqual([true, false, true, false, true]);
});

test("nothing_throws_into_page", async ({ page, sent, pageErrors }) => {
  await page.goto(site("login.html"));
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "throw-pw-1");
  // An error of a page script reaches `pageErrors` (the check below can fail).
  await page.evaluate(() => setTimeout(() => {
    throw new Error("a page error");
  }));
  await expect.poll(() => pageErrors.length).toBe(1);
  pageErrors.length = 0;

  // `postMessage` throws (a port that is closed already), in a message handler and in a page
  // state report.
  await page.evaluate(() => ((window as any).__p2passThrow = "post"));
  const before = ofType(sent, "RegisterFrame").length;
  await deliver(page, { type: "Probe" });
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(before + 1);
  await page.evaluate(() => (document.getElementById("form")!.hidden = true));
  await expect.poll(() => ofType(sent, "PageState").at(-1)?.message.has_password_field).toBe(false);
  await page.evaluate(() => (document.getElementById("form")!.hidden = false));
  await expect.poll(() => ofType(sent, "PageState").at(-1)?.message.has_password_field).toBe(true);
  // `connect` throws at once (the extension was reloaded): the tries are counted.
  await page.evaluate(() => ((window as any).__p2passThrow = "connect"));
  const connects = () => page.evaluate(() => (window as any).__p2passConnects as number);
  const tries = await connects();
  await deliver(page, { type: "Probe" });
  await page.evaluate(() => (document.getElementById("form")!.hidden = true));
  await expect.poll(connects).toBeGreaterThanOrEqual(tries + 2);
  await page.evaluate(() => ((window as any).__p2passThrow = undefined));
  // The next message gets a new port and arrives.
  await page.evaluate(() => (document.getElementById("form")!.hidden = false));
  await expect.poll(() => ofType(sent, "PageState").at(-1)?.message.has_password_field).toBe(true);

  // The page makes each read and write of an input's value throw.
  await page.evaluate(() => {
    Object.defineProperty(HTMLInputElement.prototype, "value", {
      configurable: true,
      get() {
        throw new Error("no value read");
      },
      set() {
        throw new Error("no value write");
      },
    });
  });
  await deliver(page, { type: "Probe" });
  await deliver(page, FILL);
  // Enter: the keydown, then Chrome's click on the submit button.
  await page.press("#pass", "Enter");
  await page.waitForURL(/success\.html$/);
  await settle(page);
  expect(ofType(sent, "Captured").length).toBe(0);
});

test("each_message_on_its_own_port", async ({ page, sent }) => {
  await page.goto(site("login.html"));
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(1);
  expect(ofType(sent, "PageState").length).toBe(1);
  await deliver(page, { type: "Probe" });
  await deliver(page, { type: "ReportPageState" });
  await settle(page);
  // Four messages, four ports (the fixture also checks the name, one message for each port and
  // no close by the content script).
  expect(sent.map((s) => s.message.type)).toEqual(["RegisterFrame", "PageState", "RegisterFrame", "PageState"]);
  expect(new Set(sent.map((s) => s.port)).size).toBe(4);
});

test("iframe_form_registers_in_its_frame", async ({ page, sent }) => {
  // The login form is in a frame of b.example; the top page of a.example has none.
  await page.goto(site("iframe-outer.html"));
  const hosts = () => ofType(sent, "RegisterFrame").map((s) => new URL(s.frameUrl).hostname);
  // On its own at the load, from the frame only.
  await expect.poll(hosts).toEqual(["b.example"]);
  const frame = page.frame({ url: site("iframe-inner.html", "b.example") })!;
  for (const f of [page.mainFrame(), frame]) {
    await deliver(f, { type: "Probe" });
    await settle(f);
  }
  expect(hosts()).toEqual(["b.example", "b.example"]);

  await deliver(frame, FILL);
  expect(await fieldsDiffering(frame, { "#user": FILL.username, "#pass": FILL.password })).toEqual([]);
});

test("fixture_pages_for_the_success_sign", async ({ page, sent }) => {
  // A working login leaves for a page without a password field.
  await page.goto(site("login.html"));
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "sign-pw-1");
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect(page.locator("#done")).toBeVisible();
  await expect
    .poll(() => ofType(sent, "PageState").filter((s) => s.frameUrl.endsWith("/success.html")).map((s) => s.message.has_password_field))
    .toEqual([false]);

  // A failed login shows the same form again, in a new document.
  await page.goto(site("error-reload.html"));
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "sign-pw-2");
  await page.click("#submit");
  await page.waitForURL(/error-reload\.html\?error$/);
  await expect(page.locator("#error")).toBeVisible();
  await expect
    .poll(() => ofType(sent, "PageState").filter((s) => s.frameUrl.endsWith("?error")).map((s) => s.message.has_password_field))
    .toEqual([true]);
});

test("formless_login_group", async ({ page, sent }) => {
  // A login without a <form>: the group is #login (fields and controls), not the whole page.
  await page.goto(site("formless.html"));
  await deliver(page, { type: "Probe" });
  await settle(page);
  expect(ofType(sent, "RegisterFrame").length).toBe(2);
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#user": FILL.username, "#pass": FILL.password, "#search": "" })).toEqual([]);

  // Controls that do not submit the group: the "Show" toggle (aria-pressed; clicked twice, so the
  // field is a password field again), the two reset controls, and the buttons outside the group.
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "formless-pw-1");
  for (const control of ["#show", "#show", "#clear", "#clear-all", "#help", "#search-go"]) {
    await page.click(control);
  }
  await settle(page);
  expect(ofType(sent, "Captured").length).toBe(0);

  // The group's submit control.
  await page.click("#sign-in");
  await expect.poll(() => ofType(sent, "Captured").length).toBe(1);
  expect(
    differing(ofType(sent, "Captured")[0].message, {
      type: "Captured",
      username: "alice@example.com",
      password: "formless-pw-1",
      current_password: null,
    }),
  ).toEqual([]);

  // Enter: not in a field outside the group, but in a field of it.
  await page.goto(site("formless.html"));
  await page.fill("#user", "bob@example.com");
  await page.fill("#pass", "formless-pw-2");
  await page.fill("#search", "help");
  await page.press("#search", "Enter");
  await settle(page);
  expect(ofType(sent, "Captured").length).toBe(1);
  await page.press("#pass", "Enter");
  await expect.poll(() => ofType(sent, "Captured").length).toBe(2);
  expect(
    differing(ofType(sent, "Captured")[1].message, {
      type: "Captured",
      username: "bob@example.com",
      password: "formless-pw-2",
      current_password: null,
    }),
  ).toEqual([]);

  // A residual of the rule: "Cancel" inside the group is a control of it, so its click captures
  // (no text matching). The success sign and the user's Save decision limit what follows.
  await page.goto(site("formless.html"));
  await page.fill("#user", "carol@example.com");
  await page.fill("#pass", "formless-pw-3");
  await page.click("#cancel");
  await expect.poll(() => ofType(sent, "Captured").length).toBe(3);
});

test("show_password_toggle", async ({ page, sent }) => {
  const states = () => ofType(sent, "PageState").map((s) => s.message.has_password_field);
  await page.goto(site("show-password.html"));
  await expect.poll(states).toEqual([true]);
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "shown-pw-1");
  // The shown password (type text now) is still a visible password field. (The check of the
  // change runs within the wait.)
  await page.click("#show");
  expect(await page.getAttribute("#pass", "type")).toBe("text");
  await page.waitForTimeout(300);
  expect(states()).toEqual([true]);

  // And it is still the password of a capture.
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(1);
  expect(
    differing(ofType(sent, "Captured")[0].message, {
      type: "Captured",
      username: "alice@example.com",
      password: "shown-pw-1",
      current_password: null,
    }),
  ).toEqual([]);
});

test("hidden_username_on_password_step", async ({ page, sent }) => {
  // The password step keeps the username in a hidden field marked autocomplete="username".
  await page.goto(site("two-step-pass-hidden-user.html"));
  // A fill does not write into the hidden field.
  await deliver(page, FILL);
  expect(await fieldsDiffering(page, { "#user": "alice@example.com", "#pass": FILL.password })).toEqual([]);
  // The capture takes the username from it.
  await page.fill("#pass", "step-pw-1");
  await page.click("#submit");
  await page.waitForURL(/success\.html$/);
  await expect.poll(() => ofType(sent, "Captured").length).toBe(1);
  expect(
    differing(ofType(sent, "Captured")[0].message, {
      type: "Captured",
      username: "alice@example.com",
      password: "step-pw-1",
      current_password: null,
    }),
  ).toEqual([]);
});

test("page_state_sees_style_text_changes", async ({ page, sent }) => {
  const states = () => ofType(sent, "PageState").map((s) => s.message.has_password_field);
  await page.goto(site("spa-hide.html"));
  await expect.poll(states).toEqual([true]);
  // A change of the text of an existing <style> (no new node, no attribute) hides the form, then
  // shows it again.
  await page.evaluate(() => {
    const text = document.querySelector("style")!.firstChild as Text;
    (window as any).originalStyle = text.data;
    text.data += "\n#form { display: none; }";
  });
  await expect.poll(states).toEqual([true, false]);
  await page.evaluate(() => ((document.querySelector("style")!.firstChild as Text).data = (window as any).originalStyle));
  await expect.poll(states).toEqual([true, false, true]);
});

test("report_page_state_answers_unchanged", async ({ page, sent }) => {
  const states = () => ofType(sent, "PageState").map((s) => s.message.has_password_field);
  await page.goto(site("login.html"));
  await expect.poll(states).toEqual([true]);
  // The background asks after a new top document: the frame answers with its value, also when
  // it did not change.
  await deliver(page, { type: "ReportPageState" });
  await settle(page);
  expect(states()).toEqual([true, true]);
  // Not from another extension.
  await deliver(page, { type: "ReportPageState" }, "another-extension");
  await settle(page);
  expect(states()).toEqual([true, true]);
  await page.evaluate(() => (document.getElementById("form")!.hidden = true));
  await expect.poll(states).toEqual([true, true, false]);
  await deliver(page, { type: "ReportPageState" });
  await settle(page);
  expect(states()).toEqual([true, true, false, false]);
});

test("prerendering_change_reports_again", async ({ page, sent }) => {
  const states = () => ofType(sent, "PageState").map((s) => s.message.has_password_field);
  await page.goto(site("login.html"));
  await expect.poll(states).toEqual([true]);
  // Chrome fires `prerenderingchange` on the document when the tab shows a prerendered page:
  // the frame reports again, also with no change, so that the report has the sender of an active
  // document (its reports while prerendered do not count). The headless Chromium of the tests
  // does not prerender, so the event is dispatched here.
  await page.evaluate(() => document.dispatchEvent(new Event("prerenderingchange")));
  await settle(page);
  expect(states()).toEqual([true, true]);
  await page.evaluate(() => (document.getElementById("form")!.hidden = true));
  await expect.poll(states).toEqual([true, true, false]);
  await page.evaluate(() => document.dispatchEvent(new Event("prerenderingchange")));
  await settle(page);
  expect(states()).toEqual([true, true, false, false]);
});

test("pagehide_reports_no_field", async ({ page, sent }) => {
  const inner = site("iframe-inner.html", "b.example");
  const frameStates = () =>
    ofType(sent, "PageState").filter((s) => s.frameUrl === inner).map((s) => s.message.has_password_field);
  await page.goto(site("iframe-outer.html"));
  await expect.poll(frameStates).toEqual([true]);
  // The page removes the login frame (a login that worked): its document goes away with no
  // field.
  await page.evaluate(() => document.getElementById("frame")!.remove());
  await expect.poll(frameStates).toEqual([true, false]);
});
