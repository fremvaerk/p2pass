// The extension end to end (design 2026-11-19 §10.5): the built extension in Chromium with a mock
// native host (`fixtures.ts`, `mock-host.mjs`) and the fixture sites. The popup opens as a page,
// `popup.html?tab=<id>` (the test-only target tab of Task 12), except in the test of the real
// toolbar popup. Several tests wait for the success-sign decision, 15 s after a capture (design
// §7.4); the tests of this file run in parallel, each with its own browser and mock host.
import type { Page } from "@playwright/test";

import { EXTENSION_ID, type Extension, type Login, PERSONAL, POPUP_URL, TOKEN, WORK, expect, test } from "./fixtures.ts";

test.describe.configure({ mode: "parallel", timeout: 60_000 });

const NOT_RUNNING = "p2pass is not running. Start p2pass, then open this popup again.";
const CONNECT_TITLE = "Connect this browser to p2pass";
const LOCKED = "p2pass is locked";
const STORAGE_REFUSED = "Error: Access to storage is not allowed from this context.";
/** Longer than the decision time (15 s after the capture). */
const AFTER_DECISION_MS = 16_000;
/** The wait for a badge that comes at the decision. */
const DECISION_TIMEOUT = { timeout: 20_000 };

function port(host: string): string {
  return (host === "h.example" ? process.env.P2PASS_E2E_HTTP_PORT : process.env.P2PASS_E2E_HTTPS_PORT)!;
}

function origin(host: string): string {
  return `${host === "h.example" ? "http" : "https"}://${host}:${port(host)}`;
}

function site(path: string, host = "a.example"): string {
  return `${origin(host)}/${path}`;
}

/** The site name of the prompts: the host with the port. */
function siteName(host: string): string {
  return `${host}:${port(host)}`;
}

function hex(text: string): string {
  return Buffer.from(text, "utf8").toString("hex");
}

function alpha(): Login {
  return {
    vault_id: PERSONAL,
    entry_id: "a1".repeat(16),
    title: "Alpha",
    username: "alice@example.com",
    password: "alice-pw-1",
    origins: [origin("a.example")],
  };
}

/** An account of b.example, the site of the frames. */
function bravo(): Login {
  return {
    vault_id: WORK,
    entry_id: "b2".repeat(16),
    title: "Bravo",
    username: "bob@example.com",
    password: "bob-pw-1",
    origins: [origin("b.example")],
  };
}

/** A second account of a.example. */
function bobOfA(): Login {
  return { ...bravo(), entry_id: "b3".repeat(16), origins: [origin("a.example")] };
}

function delta(): Login {
  return {
    vault_id: PERSONAL,
    entry_id: "d4".repeat(16),
    title: "Delta",
    username: "dave@example.com",
    password: "dave-pw-1",
    origins: [origin("a.example")],
  };
}

function hotel(): Login {
  return {
    vault_id: PERSONAL,
    entry_id: "e5".repeat(16),
    title: "Hotel",
    username: "henry@example.com",
    password: "henry-pw-1",
    origins: [origin("h.example")],
  };
}

/** A request without its `request_id` and `token`. */
function body({ request_id: _, token: __, ...rest }: Record<string, any>): Record<string, any> {
  return rest;
}

/** Opens the popup on `tabId` until its ready state shows, then closes it. The background keeps
 * the native port open from then on, so a check goes out at a decision (design §7.4 step 3). */
async function openPort(ext: Extension, tabId: number): Promise<void> {
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByRole("searchbox", { name: "Search" })).toBeVisible();
  await popup.close();
  expect(await ext.mock.live()).toHaveLength(1);
}

/** Clicks the popup control `name` (a fill, Save, Update, Open in p2pass) and waits until the
 * popup closed itself with `window.close()`. */
async function clickAndClose(popup: Page, name: string | RegExp): Promise<void> {
  const closed = popup.waitForEvent("close");
  await popup.getByRole("button", { name, exact: typeof name === "string" }).click();
  await closed;
}

/** Submits the login form of `page` with a user's click and waits for the next page. */
async function submit(page: Page, next: RegExp): Promise<void> {
  await Promise.all([page.waitForURL(next), page.click("#submit")]);
}

test("pair_then_fill_top_frame", async ({ ext }) => {
  await ext.mock.set({ logins: [alpha()], delays: { Pair: 500 } });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByText(CONNECT_TITLE, { exact: true })).toBeVisible();
  await popup.getByRole("button", { name: "Connect" }).click();
  await expect(popup.getByText("Confirm in p2pass", { exact: true })).toBeVisible();
  // After `Paired`, the background stores the token and sends `Refresh`: the open popup shows the
  // accounts without a new open.
  const account = popup.getByRole("button", { name: /Alpha/ });
  await expect(account).toBeVisible();
  expect((await ext.mock.requests("Pair")).map(body)).toEqual([{ type: "Pair", kind: "Browser", label: "Chrome" }]);
  expect(await ext.storedToken()).toBe(TOKEN);
  expect((await ext.mock.requests("Status")).at(-1)?.token).toBe(TOKEN);
  // A new connection after the pairing: a connection keeps its first client.
  expect((await ext.mock.events("start")).length).toBe(2);
  await clickAndClose(popup, /Alpha/);
  await expect.poll(() => page.inputValue("#pass")).toBe("alice-pw-1");
  expect(await page.inputValue("#user")).toBe("alice@example.com");
  expect(await page.inputValue("#team")).toBe("");
  expect((await ext.mock.requests("GetCredential")).map(body)).toEqual([
    { type: "GetCredential", vault_id: PERSONAL, entry_id: alpha().entry_id, origin: origin("a.example") },
  ]);
});

test("fill_cross_origin_iframe_only_that_frame", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [bravo()] });
  const { page, tabId } = await ext.newTab(site("iframe-outer-login.html"));
  await ext.registered(tabId);
  await ext.waitSeen(
    (s) => s.type === "RegisterFrame" && s.tabId === tabId && s.frameId !== 0 && s.url!.startsWith(origin("b.example")),
    "the login form of the frame",
  );
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByRole("button", { name: /Bravo/ })).toBeVisible();
  // The top frame's site has no account: only the frame's site shows.
  await expect(popup.locator(".site-head")).toHaveText([siteName("b.example")]);
  expect((await ext.mock.requests("ListMatching")).map((r) => r.origin)).toEqual([origin("a.example"), origin("b.example")]);
  await clickAndClose(popup, /Bravo/);
  const inner = page.frame({ url: site("iframe-inner.html", "b.example") })!;
  await expect.poll(() => inner.inputValue("#pass")).toBe("bob-pw-1");
  expect(await inner.inputValue("#user")).toBe("bob@example.com");
  expect(await page.inputValue("#user")).toBe("");
  expect(await page.inputValue("#pass")).toBe("");
  expect((await ext.mock.requests("GetCredential")).map((r) => r.origin)).toEqual([origin("b.example")]);
});

test("navigation_during_get_credential_drops_fill", async ({ ext }) => {
  await ext.pair();
  // The `Credential` waits until the test releases it.
  await ext.mock.set({ logins: [alpha()], hold: ["GetCredential"] });
  const { page, tabId } = await ext.newTab(site("login.html"));
  const first = await ext.registered(tabId);
  const popup = await ext.openPopup(tabId);
  const closed = popup.waitForEvent("close");
  await popup.getByRole("button", { name: /Alpha/ }).click();
  await ext.mock.waitForRequest("GetCredential");
  // The tab gets a new document with the same form, and its content script is live.
  await page.goto(site("login.html"));
  await ext.registered(tabId, [first]);
  await ext.mock.release("GetCredential");
  await expect.poll(async () => (await ext.mock.sent("Credential")).length).toBe(1);
  // The background got the answer and sent the fill (then the popup closes).
  await closed;
  // Chrome drops the fill: it names the old document. A delivery would take milliseconds.
  await page.waitForTimeout(500);
  expect(await page.inputValue("#user")).toBe("");
  expect(await page.inputValue("#pass")).toBe("");
});

test("worker_stopped_before_popup_still_fills", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  await expect.poll(() => ext.frameTable(tabId)).toEqual({ "0": true });
  const { restarted } = await ext.stopWorker();
  const popup = await ext.openPopup(tabId);
  await restarted;
  // The new worker probed the tab again (its registry starts empty).
  await expect(popup.getByRole("button", { name: /Alpha/ })).toBeVisible();
  await clickAndClose(popup, /Alpha/);
  await expect.poll(() => page.inputValue("#pass")).toBe("alice-pw-1");
  expect(await page.inputValue("#user")).toBe("alice@example.com");
});

test("content_script_cannot_read_token", async ({ ext }) => {
  await ext.pair();
  for (const round of ["at the first start", "after a restart with the same profile"]) {
    const { page, tabId } = await ext.newTab(site("login.html"));
    await ext.registered(tabId);
    // The control: the worker (a trusted context) reads the token, and the session area has data.
    expect(await ext.storedToken(), round).toBe(TOKEN);
    const sessionKeys = async () => (await ext.worker()).evaluate(() => chrome.storage.session.get(null).then(Object.keys));
    await expect.poll(sessionKeys, { message: round }).toContain("pending");
    const world = await ext.contentWorld(page);
    expect(await world.evaluate("chrome.runtime.id"), round).toEqual({ value: EXTENSION_ID });
    for (const read of [
      "chrome.storage.local.get(null)",
      'chrome.storage.local.get("token")',
      "chrome.storage.session.get(null)",
    ]) {
      const result = await world.evaluate(`${read}.then((items) => JSON.stringify(items))`);
      expect(result, `${round}: ${read}`).toEqual({ error: STORAGE_REFUSED });
    }
    await world.detach();
    if (round === "at the first start") {
      await ext.restart();
    }
  }
});

test("late_form_fills", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  // The form appears 1 s after the load.
  const { page, tabId } = await ext.newTab(site("late-form.html"));
  await page.waitForTimeout(2_000);
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByRole("button", { name: /Alpha/ })).toBeVisible();
  await clickAndClose(popup, /Alpha/);
  await expect.poll(() => page.inputValue("#pass")).toBe("alice-pw-1");
  expect(await page.inputValue("#user")).toBe("alice@example.com");
});

test("synthetic_submit_no_capture", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const tabs = [];
  for (let i = 0; i < 4; i++) {
    const tab = await ext.newTab(site("login.html"));
    await ext.registered(tab.tabId);
    tabs.push(tab);
  }
  await openPort(ext, tabs[0].tabId);
  const [byRequestSubmit, byClick, byEvents, byUser] = tabs;
  for (const { page } of [byRequestSubmit, byClick, byEvents]) {
    await page.fill("#user", "alice@example.com");
    await page.fill("#pass", "alice-pw-2");
  }
  // `form.requestSubmit()` from a page script: a trusted `submit` event without a user.
  await Promise.all([
    byRequestSubmit.page.waitForURL(/success\.html$/),
    byRequestSubmit.page.evaluate(() => (document.getElementById("form") as HTMLFormElement).requestSubmit()),
  ]);
  // `button.click()` from a page script: an untrusted click.
  await Promise.all([
    byClick.page.waitForURL(/success\.html$/),
    byClick.page.evaluate(() => document.getElementById("submit")!.click()),
  ]);
  // A synthetic `submit` event and a synthetic Enter, then the page leaves the form.
  await byEvents.page.evaluate(() => {
    document.getElementById("form")!.dispatchEvent(new SubmitEvent("submit", { bubbles: true, cancelable: true }));
    const enter = { key: "Enter", code: "Enter", bubbles: true, cancelable: true };
    document.getElementById("pass")!.dispatchEvent(new KeyboardEvent("keydown", enter));
  });
  await byEvents.page.goto(site("success.html"));
  // The control, in the same window: a user's click on the same form makes a capture.
  await byUser.page.fill("#user", "carol@example.com");
  await byUser.page.fill("#pass", "carol-pw-1");
  await submit(byUser.page, /success\.html$/);
  // Each form is gone: a capture has the success sign and a badge at its decision.
  await byUser.page.waitForTimeout(AFTER_DECISION_MS);
  await expect.poll(() => ext.badge(byUser.tabId)).toBe("1");
  for (const { tabId } of [byRequestSubmit, byClick, byEvents]) {
    expect(await ext.badge(tabId)).toBe("");
  }
  // The recorder of the worker that got the messages is there (it saw the forms register).
  const seen = await ext.seen();
  expect(seen.filter((s) => s.type === "RegisterFrame").map((s) => s.tabId)).toEqual(
    expect.arrayContaining(tabs.map((tab) => tab.tabId)),
  );
  expect(seen.filter((s) => s.type === "Captured").map((s) => s.tabId)).toEqual([byUser.tabId]);
  expect(await ext.pendingTabs()).toEqual([String(byUser.tabId)]);
  expect((await ext.mock.requests("CheckLogin")).map((r) => r.username)).toEqual(["carol@example.com"]);
});

test("save_after_working_login", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  expect(await ext.expiryAlarm()).toBeNull();
  await page.fill("#user", "carol@example.com");
  await page.fill("#team", "Red");
  await page.fill("#pass", "carol-pw-1");
  await submit(page, /success\.html$/);
  // The capture is a pending save, with the expiry alarm while it exists; no badge before the
  // decision.
  await expect.poll(() => ext.pendingTabs()).toEqual([String(tabId)]);
  expect(await ext.expiryAlarm()).toEqual({ periodInMinutes: 1 });
  expect(await ext.badge(tabId)).toBe("");
  await expect.poll(() => ext.badge(tabId), DECISION_TIMEOUT).toBe("1");
  // Chrome clears a tab's badge at a navigation; the background sets it again at its next use
  // (here the new page's report).
  await page.goto(site("success.html"));
  await expect.poll(() => ext.badge(tabId)).toBe("1");
  // The popup opens the port; the check (`New`) runs, then the prompt shows.
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByText(`Save login for ${siteName("a.example")}?`, { exact: true })).toBeVisible();
  await expect(popup.getByRole("textbox", { name: "Username" })).toHaveValue("carol@example.com");
  await expect(popup.getByRole("combobox", { name: "Vault" })).toHaveValue(PERSONAL);
  await clickAndClose(popup, "Save");
  expect((await ext.mock.requests("CheckLogin")).map(body)).toEqual([
    {
      type: "CheckLogin",
      origin: origin("a.example"),
      username: "carol@example.com",
      password: hex("carol-pw-1"),
      current_password: null,
    },
  ]);
  expect((await ext.mock.requests("SaveCredential")).map(body)).toEqual([
    {
      type: "SaveCredential",
      origin: origin("a.example"),
      vault_id: PERSONAL,
      username: "carol@example.com",
      password: hex("carol-pw-1"),
    },
  ]);
  await expect.poll(() => ext.badge(tabId)).toBe("");
  expect(await ext.pendingTabs()).toEqual([]);
  await expect.poll(() => ext.expiryAlarm()).toBeNull();
});

test("typed_existing_username_switches_to_update", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha(), bobOfA()] });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  await page.fill("#user", "carol@example.com");
  await page.fill("#pass", "carol-pw-1");
  await submit(page, /success\.html$/);
  await expect.poll(() => ext.badge(tabId), DECISION_TIMEOUT).toBe("1");
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByText(`Save login for ${siteName("a.example")}?`, { exact: true })).toBeVisible();
  // A typed username that an account of the site has: the update prompt for that account.
  await popup.getByRole("textbox", { name: "Username" }).fill("bob@example.com");
  await expect(popup.getByText("Update password for bob@example.com?", { exact: true })).toBeVisible();
  await expect(popup.getByRole("button", { name: "Save", exact: true })).toHaveCount(0);
  await clickAndClose(popup, "Update");
  expect((await ext.mock.requests("UpdatePassword")).map(body)).toEqual([
    {
      type: "UpdatePassword",
      vault_id: WORK,
      entry_id: bobOfA().entry_id,
      origin: origin("a.example"),
      username: "bob@example.com",
      password: hex("carol-pw-1"),
    },
  ]);
  expect(await ext.mock.requests("SaveCredential")).toEqual([]);
});

test("failed_login_no_badge", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const { page, tabId } = await ext.newTab(site("error-reload.html"));
  const first = await ext.registered(tabId);
  await openPort(ext, tabId);
  await page.fill("#user", "alice@example.com");
  await page.fill("#pass", "wrong-pw");
  await submit(page, /\?error$/);
  // The control: the click made a capture. The new page shows the form again.
  await ext.waitSeen((s) => s.type === "Captured" && s.tabId === tabId, "the capture");
  await ext.registered(tabId, [first]);
  await expect(page.locator("#error")).toBeVisible();
  await page.waitForTimeout(AFTER_DECISION_MS);
  expect(await ext.badge(tabId)).toBe("");
  expect(await ext.pendingTabs()).toEqual([]);
  expect(await ext.mock.requests("CheckLogin")).toEqual([]);
});

test("update_after_change_and_on_change_page_without_username", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha(), delta()] });
  const login = await ext.newTab(site("login.html"));
  const change = await ext.newTab(site("change-nouser.html"));
  await ext.registered(login.tabId);
  await ext.registered(change.tabId);
  // A login with a new password for an account that exists.
  await login.page.fill("#user", "alice@example.com");
  await login.page.fill("#pass", "alice-pw-2");
  // A change form without a username field: the current password names the account.
  await change.page.fill("#current", "dave-pw-1");
  await change.page.fill("#new", "dave-pw-2");
  await change.page.fill("#confirm", "dave-pw-2");
  await submit(login.page, /success\.html$/);
  await submit(change.page, /success\.html$/);
  await expect.poll(() => ext.badge(login.tabId), DECISION_TIMEOUT).toBe("1");
  await expect.poll(() => ext.badge(change.tabId), DECISION_TIMEOUT).toBe("1");

  let popup = await ext.openPopup(login.tabId);
  await expect(popup.getByText("Update password for alice@example.com?", { exact: true })).toBeVisible();
  await clickAndClose(popup, "Update");
  popup = await ext.openPopup(change.tabId);
  await expect(popup.getByText("Update password for dave@example.com?", { exact: true })).toBeVisible();
  await clickAndClose(popup, "Update");

  const checks = (await ext.mock.requests("CheckLogin")).map(body);
  expect(checks).toHaveLength(2);
  expect(checks).toEqual(
    expect.arrayContaining([
      {
        type: "CheckLogin",
        origin: origin("a.example"),
        username: "alice@example.com",
        password: hex("alice-pw-2"),
        current_password: null,
      },
      {
        type: "CheckLogin",
        origin: origin("a.example"),
        username: "",
        password: hex("dave-pw-2"),
        current_password: hex("dave-pw-1"),
      },
    ]),
  );
  expect((await ext.mock.sent("LoginCheck")).map((answer) => answer.status)).toEqual(["Changed", "Changed"]);
  expect((await ext.mock.requests("UpdatePassword")).map(body)).toEqual([
    {
      type: "UpdatePassword",
      vault_id: PERSONAL,
      entry_id: alpha().entry_id,
      origin: origin("a.example"),
      username: "alice@example.com",
      password: hex("alice-pw-2"),
    },
    {
      type: "UpdatePassword",
      vault_id: PERSONAL,
      entry_id: delta().entry_id,
      origin: origin("a.example"),
      username: "dave@example.com",
      password: hex("dave-pw-2"),
    },
  ]);
  for (const { tabId } of [login, change]) {
    await expect.poll(() => ext.badge(tabId)).toBe("");
  }
});

test("known_sets_no_badge", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  // A known login, and as the control a new one in a second tab, in the same decision window.
  const known = await ext.newTab(site("login.html"));
  const fresh = await ext.newTab(site("login.html"));
  await ext.registered(known.tabId);
  await ext.registered(fresh.tabId);
  await openPort(ext, known.tabId);
  await ext.recordBadges();
  await known.page.fill("#user", "alice@example.com");
  await known.page.fill("#pass", "alice-pw-1");
  await fresh.page.fill("#user", "carol@example.com");
  await fresh.page.fill("#pass", "carol-pw-1");
  await submit(known.page, /success\.html$/);
  await submit(fresh.page, /success\.html$/);
  // At the decision, the checks go out on the open port: `Known`, and `New` for the control.
  await expect
    .poll(async () => (await ext.mock.sent("LoginCheck")).map((answer) => answer.status).sort(), DECISION_TIMEOUT)
    .toEqual(["Known", "New"]);
  await expect.poll(() => ext.badge(fresh.tabId)).toBe("1");
  expect((await ext.mock.requests("CheckLogin")).map(body)).toEqual(
    expect.arrayContaining([
      {
        type: "CheckLogin",
        origin: origin("a.example"),
        username: "alice@example.com",
        password: hex("alice-pw-1"),
        current_password: null,
      },
    ]),
  );
  await expect.poll(() => ext.pendingTabs()).toEqual([String(fresh.tabId)]);
  // The badge of the known login was never set, also not while its check ran; the recorder saw
  // the control's badge.
  const calls = await ext.badgeCalls();
  expect(calls?.filter((call) => call.tabId === fresh.tabId && call.text === "1").length).toBeGreaterThan(0);
  expect(calls?.filter((call) => call.tabId === known.tabId && call.text !== "")).toEqual([]);
  expect(await ext.badge(known.tabId)).toBe("");
});

test("http_site_fills_and_shows_not_secure", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [hotel()] });
  const { page, tabId } = await ext.newTab(site("login.html", "h.example"));
  await ext.registered(tabId);
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByRole("button", { name: /Hotel/ })).toBeVisible();
  await expect(popup.locator(".site-head .insecure")).toHaveText("Not secure (http)");
  expect((await ext.mock.requests("ListMatching")).map((r) => r.origin)).toEqual([origin("h.example")]);
  await clickAndClose(popup, /Hotel/);
  await expect.poll(() => page.inputValue("#pass")).toBe("henry-pw-1");
  expect(await page.inputValue("#user")).toBe("henry@example.com");
});

test("states_locked_not_paired_not_running_removed", async ({ ext }) => {
  await ext.mock.set({ logins: [alpha()] });
  const { tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  // Not paired: the popup offers to connect; it does not start the host.
  let popup = await ext.openPopup(tabId);
  await expect(popup.getByText(CONNECT_TITLE, { exact: true })).toBeVisible();
  expect(await ext.mock.pids()).toEqual([]);
  await popup.close();
  // Not running: the host exits at once.
  await ext.pair();
  await ext.mock.set({ start: "exit" });
  popup = await ext.openPopup(tabId);
  await expect(popup.getByText(NOT_RUNNING, { exact: true })).toBeVisible();
  expect((await ext.mock.events("exit-at-start")).length).toBeGreaterThan(0);
  await popup.close();
  // Locked: Unlock sends `ShowApp` with the token.
  await ext.mock.set({ start: "run", locked: true });
  popup = await ext.openPopup(tabId);
  await expect(popup.getByText(LOCKED, { exact: true })).toBeVisible();
  await popup.getByRole("button", { name: "Unlock p2pass" }).click();
  await expect.poll(async () => (await ext.mock.requests("ShowApp")).map(body)).toEqual([{ type: "ShowApp" }]);
  expect((await ext.mock.requests("ShowApp"))[0].token).toBe(TOKEN);
  // The pushes reach the open popup through the background's `Refresh`.
  await ext.mock.set({ locked: false });
  await ext.mock.push("Unlocked");
  await expect(popup.getByRole("button", { name: /Alpha/ })).toBeVisible();
  await ext.mock.set({ locked: true });
  await ext.mock.push("Locked");
  await expect(popup.getByText(LOCKED, { exact: true })).toBeVisible();
  // Removed while the extension last heard `Locked` (the mock keeps the connection open, as for an
  // `Unpaired` answer): `Unpaired` deletes the token, and the popup shows the pairing state, not
  // the locked one (design §7.5).
  await ext.mock.set({ token: "77".repeat(32) });
  await ext.mock.push("Unpaired");
  await expect(popup.getByText(CONNECT_TITLE, { exact: true })).toBeVisible();
  expect(await ext.storedToken()).toBeNull();
});

test("mock_exits_during_get_credential", async ({ ext }) => {
  await ext.pair();
  // The app quits at `GetCredential` and does not come back.
  await ext.mock.set({ logins: [alpha()], quitOn: "GetCredential" });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  const popup = await ext.openPopup(tabId);
  await popup.getByRole("button", { name: /Alpha/ }).click();
  // The popup leaves the waiting state.
  await expect(popup.getByText(NOT_RUNNING, { exact: true })).toBeVisible();
  expect(await ext.mock.events("quit")).toHaveLength(1);
  expect(await ext.mock.sent("Credential")).toEqual([]);
  expect(await page.inputValue("#user")).toBe("");
  expect(await page.inputValue("#pass")).toBe("");
});

test("popup_on_about_blank_shows_search_only", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const { tabId } = await ext.newTab();
  const popup = await ext.openPopup(tabId);
  const search = popup.getByRole("searchbox", { name: "Search" });
  await expect(search).toBeVisible();
  await expect(search).toBeFocused();
  await expect(popup.locator("#state")).toBeEmpty();
  expect(await ext.mock.requests("ListMatching")).toEqual([]);
  await search.fill("alpha");
  await expect(popup.getByText("Not for this site", { exact: true })).toBeVisible();
  await clickAndClose(popup, "Open in p2pass");
  expect((await ext.mock.requests("OpenEntry")).map(body)).toEqual([
    { type: "OpenEntry", vault_id: PERSONAL, entry_id: alpha().entry_id },
  ]);
});

test("action_popup_finds_active_tab_and_closes_after_fill", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  await page.bringToFront();
  // The real popup of the toolbar button: no `?tab=`, no `tabs` permission.
  const popup = await ext.openActionPopup();
  const state = await ext.waitSeen((s) => s.type === "PopupState", "the popup's state request");
  expect(state).toMatchObject({ tab: tabId, url: POPUP_URL });
  await expect
    .poll(() => popup.evaluate<string | null>("document.querySelector('.site .account .title')?.textContent ?? null"))
    .toBe("Alpha");
  await popup.evaluate("document.querySelector('.site .account').click(), true");
  await popup.closed;
  await expect.poll(() => page.inputValue("#pass")).toBe("alice-pw-1");
  expect(await page.inputValue("#user")).toBe("alice@example.com");
});

test("action_popup_closes_after_open_in_p2pass", async ({ ext }) => {
  await ext.pair();
  // The account is not for the tab's site: the search offers to open it in p2pass.
  await ext.mock.set({ logins: [alpha()] });
  const { page, tabId } = await ext.newTab(site("login.html", "b.example"));
  await ext.registered(tabId);
  await page.bringToFront();
  const popup = await ext.openActionPopup();
  await expect
    .poll(() => popup.evaluate<boolean>("!document.getElementById('search').hidden"))
    .toBe(true);
  await popup.evaluate(
    "(() => { const q = document.getElementById('query'); q.value = 'alpha'; q.dispatchEvent(new Event('input')); return true; })()",
  );
  const open = "[...document.querySelectorAll('#results button')].find((b) => b.textContent === 'Open in p2pass')";
  await expect.poll(() => popup.evaluate<boolean>(`${open} !== undefined`)).toBe(true);
  await popup.evaluate(`${open}.click(), true`);
  await popup.closed;
  expect((await ext.mock.requests("OpenEntry")).map(body)).toEqual([
    { type: "OpenEntry", vault_id: PERSONAL, entry_id: alpha().entry_id },
  ]);
});

test("removed_iframe_login_reaches_save_prompt", async ({ ext }) => {
  await ext.pair();
  const { page, tabId } = await ext.newTab(site("iframe-remove-outer.html"));
  const frame = await ext.waitSeen(
    (s) => s.type === "RegisterFrame" && s.tabId === tabId && s.frameId !== 0,
    "the login form of the frame",
  );
  const inner = page.frame({ url: site("iframe-remove-inner.html", "b.example") })!;
  await inner.fill("#user", "erin@example.com");
  await inner.fill("#pass", "erin-pw-1");
  await inner.click("#submit");
  // The outer page removed the frame.
  await expect(page.locator("#outer")).toHaveText("You are signed in.");
  await ext.waitSeen((s) => s.type === "Captured" && s.documentId === frame.documentId, "the capture");
  // The removed frame's `pagehide` report comes with Chrome's whole sender, and its document is
  // not active; every report before it is of an active document.
  const removed = await ext.waitSeen(
    (s) => s.type === "PageState" && s.documentId === frame.documentId && s.visible === false,
    "the removed frame's report",
  );
  expect(removed).toMatchObject({ tabId, frameId: frame.frameId, url: site("iframe-remove-inner.html", "b.example") });
  expect(removed.documentLifecycle).not.toBe("active");
  const reports = (await ext.seen()).filter((s) => s.type === "PageState");
  const at = reports.findIndex((s) => s.documentId === frame.documentId && s.visible === false);
  expect(reports.slice(0, at).map((s) => s.documentLifecycle)).toEqual(reports.slice(0, at).map(() => "active"));
  // No frame shows a password field: the success sign holds at the decision.
  await expect.poll(() => ext.frameTable(tabId)).toEqual({ "0": false });
  await expect.poll(() => ext.badge(tabId), DECISION_TIMEOUT).toBe("1");
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByText(`Save login for ${siteName("b.example")}?`, { exact: true })).toBeVisible();
  await clickAndClose(popup, "Save");
  expect((await ext.mock.requests("SaveCredential")).map(body)).toEqual([
    {
      type: "SaveCredential",
      origin: origin("b.example"),
      vault_id: PERSONAL,
      username: "erin@example.com",
      password: hex("erin-pw-1"),
    },
  ]);
});

test("navigation_reports_of_old_document_come_first", async ({ ext }) => {
  const { page, tabId } = await ext.newTab(site("iframe-outer.html"));
  const old = await ext.waitSeen(
    (s) => s.type === "RegisterFrame" && s.tabId === tabId && s.frameId !== 0,
    "the login form of the frame",
  );
  const frameId = old.frameId!;
  // The frame goes to another page of its site with a password field.
  const inner = page.frame({ url: site("iframe-inner.html", "b.example") })!;
  await inner.evaluate(() => location.assign("login.html"));
  const fresh = await ext.waitSeen(
    (s) => s.type === "RegisterFrame" && s.frameId === frameId && s.documentId !== old.documentId,
    "the frame's new document",
  );
  await expect.poll(() => ext.frameTable(tabId)).toEqual({ "0": false, [String(frameId)]: true });
  const ofFrame = (await ext.seen()).filter((s) => s.type === "PageState" && s.frameId === frameId);
  // The top frame goes to a page with a password field (the frame goes away with its page).
  const top = (await ext.seen()).find((s) => s.type === "PageState" && s.tabId === tabId && s.frameId === 0)!;
  await page.goto(site("login.html"));
  const freshTop = await ext.registered(tabId, [top.documentId!]);
  await expect.poll(() => ext.frameTable(tabId)).toEqual({ "0": true });
  const ofTop = (await ext.seen()).filter((s) => s.type === "PageState" && s.tabId === tabId && s.frameId === 0);

  for (const [reports, before, after] of [
    [ofFrame, old.documentId, fresh.documentId],
    [ofTop, top.documentId, freshTop],
  ] as const) {
    const firstNew = reports.findIndex((s) => s.documentId === after);
    expect(firstNew, "a report of the new document").toBeGreaterThan(-1);
    // Every report of the old document, its `pagehide` report too, comes before the first report
    // of the new one, so none of them can change the new document's entry.
    expect(reports.slice(0, firstNew).some((s) => s.documentId === before && s.visible === false)).toBe(true);
    expect(reports.slice(firstNew).filter((s) => s.documentId === before)).toEqual([]);
    expect(reports.slice(firstNew).map((s) => s.documentLifecycle)).toEqual(reports.slice(firstNew).map(() => "active"));
  }
});

test("popup_page_receives_no_content_message", async ({ ext }) => {
  await ext.pair();
  await ext.mock.set({ logins: [alpha()] });
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  // `popup.html` open in a tab while a capture happens on another tab. Each message that its
  // `chrome.runtime.onMessage` gets is recorded in the page (the popup's own listener gets the
  // same ones); a password check runs in the page, so that no value comes to the test output.
  const popup = await ext.openPopup(tabId);
  await expect(popup.getByRole("button", { name: /Alpha/ })).toBeVisible();
  await popup.evaluate(() => {
    const w = window as any;
    w.__heard = [];
    chrome.runtime.onMessage.addListener((message: unknown) => void w.__heard.push(message));
  });
  const password = "leak-pw-1";
  await page.fill("#user", "carol@example.com");
  await page.fill("#pass", password);
  await submit(page, /success\.html$/);
  // The control: the background got the capture on its port.
  await ext.waitSeen((s) => s.type === "Captured" && s.tabId === tabId, "the capture in the background");
  await expect.poll(() => ext.pendingTabs()).toEqual([String(tabId)]);
  // The new page's report too, so that a message after the capture had time to come.
  await ext.waitSeen((s) => s.type === "PageState" && s.tabId === tabId && s.url?.endsWith("/success.html") === true, "the next page's report");
  const heard = await popup.evaluate((secret) => {
    const messages: unknown[] = (window as any).__heard;
    return {
      types: messages.map((m) => String((m as { type?: unknown } | null)?.type)),
      password: JSON.stringify(messages).includes(secret),
      connectListeners: chrome.runtime.onConnect.hasListeners(),
    };
  }, password);
  expect(heard.types.filter((type) => ["RegisterFrame", "PageState", "Captured"].includes(type))).toEqual([]);
  expect(heard.password, "the typed password reached the popup page").toBe(false);
  // The popup has no `onConnect` listener, so no content port reaches it.
  expect(heard.connectListeners).toBe(false);
});

test("capture_after_worker_stop_reaches_new_worker", async ({ ext }) => {
  // A single-page app: the submit stays in the document, so the frame is still there while the
  // capture's port starts the worker again (the content script keeps no port of the old worker).
  const { page, tabId } = await ext.newTab(site("spa-hide.html"));
  await ext.registered(tabId);
  const { restarted } = await ext.stopWorker();
  await page.fill("#user", "carol@example.com");
  await page.fill("#pass", "stop-pw-1");
  await page.click("#submit");
  await expect(page.locator("#signed-in")).toBeVisible();
  await restarted;
  // Playwright gives no handle of the new worker, so an extension page reads the stored state.
  const reader = await ext.context.newPage();
  await reader.goto(`${POPUP_URL}?tab=${tabId}`);
  const pendingTabs = () =>
    reader.evaluate(() =>
      chrome.storage.session.get("pending").then((items) => Object.keys((items.pending as any)?.pending ?? {})),
    );
  await expect.poll(pendingTabs).toEqual([String(tabId)]);
  // The next message of the page reaches the new worker on a new port too: the form is back
  // before the decision, so the pending save is dropped.
  await page.click("#sign-out");
  await expect.poll(pendingTabs).toEqual([]);
});

test("reload_puts_content_script_into_open_tabs", async ({ ext }) => {
  await ext.mock.set({ logins: [alpha()] });
  await ext.pair();
  const { page, tabId } = await ext.newTab(site("login.html"));
  const documentId = await ext.registered(tabId);
  // The tab is not reloaded: its old content script can no longer reach the extension, so only a
  // new one that the background puts in at the reload answers the popup's probe.
  await ext.reloadExtension();
  await expect.poll(() => ext.contentStarted(tabId), { message: "the new content script" }).toBe(true);
  const popup = await ext.openPopup(tabId);
  // The answer to the probe comes from the same document: the tab was not loaded again.
  await ext.waitSeen(
    (s) => s.type === "RegisterFrame" && s.tabId === tabId && s.frameId === 0 && s.documentId === documentId,
    "the probe answer of the same document",
  );
  await clickAndClose(popup, /Alpha/);
  await expect.poll(() => page.inputValue("#pass")).toBe("alice-pw-1");
  expect(await page.inputValue("#user")).toBe("alice@example.com");
});

test("second_injection_starts_no_second_script", async ({ ext }) => {
  await ext.mock.set({ logins: [alpha()] });
  await ext.pair();
  const { page, tabId } = await ext.newTab(site("login.html"));
  await ext.registered(tabId);
  // The background's injection after an install or a reload also reaches a frame where the
  // manifest's content script already runs (a tab that loaded in between).
  await (await ext.worker()).evaluate(
    (tab) =>
      chrome.scripting
        .executeScript({ target: { tabId: tab, allFrames: true }, files: ["content.js"] })
        .then(() => undefined),
    tabId,
  );
  const popup = await ext.openPopup(tabId);
  await clickAndClose(popup, /Alpha/);
  await expect.poll(() => page.inputValue("#pass")).toBe("alice-pw-1");
  // One script: a RegisterFrame at its start and one for the popup's probe. A second script in
  // the frame would send one more of each.
  const registers = (await ext.seen()).filter((s) => s.type === "RegisterFrame" && s.tabId === tabId);
  expect(registers.length).toBe(2);
});
