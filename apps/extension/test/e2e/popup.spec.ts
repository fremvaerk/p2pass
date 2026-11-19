// The popup (`dist/popup.html`) as a file page, without the extension: a stand-in for `chrome`
// answers each popup message from a fixed table that a test can change, records each message,
// and gives the listeners of `chrome.runtime.onMessage` a message as the background does
// (`Refresh`). `window.close` only records the call, so that the page stays for the checks. A
// test can hold the answers of some message types and give them later, in any order.
//
// Chromium refuses a module script of a file page (CORS) unless file pages may read files.
import { existsSync } from "node:fs";

import { test as base, expect, type Page } from "@playwright/test";

const POPUP = new URL("../../dist/popup.html", import.meta.url);
if (!existsSync(POPUP)) {
  throw new Error("dist/popup.html is missing: run `npm run build` first");
}

type Answers = {
  /** The answer to `PopupState`. */
  state: unknown;
  /** The answers to `PopupSearch` by query, one per call; the last one stays. */
  search?: Record<string, unknown[]>;
  /** The answers to the actions by message type; `{ ok: true }` when not named. */
  done?: Record<string, unknown>;
  /** The message types whose answers wait for `release` (each answer is taken at the send). */
  hold?: string[];
};

/** The stand-in for the popup's `chrome`, in the page before its script runs. */
function shim(answers: Answers) {
  const w = window as any;
  w.__sent = [];
  w.__answers = answers;
  w.__held = [];
  const listeners: ((message: unknown, sender: unknown, respond: () => void) => unknown)[] = [];
  const answer = (message: { type: string; query?: string }) => {
    const table: Answers = w.__answers;
    if (message.type === "PopupState") {
      return table.state;
    }
    if (message.type === "PopupSearch") {
      const list = table.search?.[message.query ?? ""];
      if (list === undefined || list.length === 0) {
        return { results: [], truncated: false };
      }
      return list.length > 1 ? list.shift() : list[0];
    }
    return table.done?.[message.type] ?? { ok: true };
  };
  const runtime = {
    id: "p2pass-test",
    sendMessage(message: { type: string }) {
      w.__sent.push(JSON.parse(JSON.stringify(message)));
      const value = structuredClone(answer(message));
      if ((w.__answers as Answers).hold?.includes(message.type)) {
        return new Promise((resolve) => w.__held.push(() => resolve(value)));
      }
      return Promise.resolve(value);
    },
    onMessage: { addListener: (fn: (typeof listeners)[number]) => listeners.push(fn) },
  };
  const tabs = { query: async () => [{ id: 99 }] };
  Object.defineProperty(window, "chrome", {
    value: { runtime, tabs },
    configurable: true,
    writable: true,
  });
  w.close = () => w.__sent.push({ type: "close" });
  /** Gives `message` to each listener, from `sender` (the background by default); gives what
   * each listener returned. */
  w.__deliver = (message: unknown, sender: unknown = { id: runtime.id }) =>
    listeners.map((fn) => fn(message, sender, () => w.__sent.push({ type: "responded" })));
}

const test = base.extend<{ pageErrors: string[] }>({
  pageErrors: async ({ page }, use) => {
    const errors: string[] = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") {
        errors.push(message.text());
      }
    });
    await use(errors);
    expect(errors, "errors in the page").toEqual([]);
  },
});
test.use({ launchOptions: { args: ["--allow-file-access-from-files"] } });

/** Opens the popup with `answers`; `query` is the popup URL's query (the target tab). */
async function open(page: Page, answers: Answers, query = "?tab=7"): Promise<void> {
  await page.addInitScript(shim, answers);
  await page.goto(`${POPUP.href}${query}`);
}

type Sent = { type: string; [key: string]: unknown };

async function sent(page: Page): Promise<Sent[]> {
  return page.evaluate(() => (window as any).__sent);
}

function ofType(messages: Sent[], type: string): Sent[] {
  return messages.filter((m) => m.type === type);
}

async function setAnswers(page: Page, answers: Partial<Answers>): Promise<void> {
  await page.evaluate((a) => Object.assign((window as any).__answers, a), answers);
}

/** The background's `Refresh`. */
async function refresh(page: Page): Promise<void> {
  await page.evaluate(() => (window as any).__deliver({ type: "Refresh" }));
}

/** The background's `Refresh`, then the wait until the new view replaced every node of the
 * old one. */
async function refreshed(page: Page): Promise<void> {
  await page.evaluate(() => {
    for (const node of document.querySelectorAll("#state *")) {
      node.setAttribute("data-old", "");
    }
    (window as any).__deliver({ type: "Refresh" });
  });
  await expect(page.locator("#state [data-old]")).toHaveCount(0);
}

/** `value` with new refs (`a…` → `b…`), as each state answer gives new refs for the same
 * accounts. */
function renumbered<T>(value: T): T {
  return JSON.parse(JSON.stringify(value).replaceAll('"ref":"a', '"ref":"b'));
}

/** Presses Enter and gives the page time to send what it would send. */
async function pressEnter(page: Page): Promise<void> {
  await page.keyboard.press("Enter");
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 100)));
}

/** The number of held answers so far (given or not). */
async function held(page: Page): Promise<number> {
  return page.evaluate(() => (window as any).__held.length);
}

/** Gives the held answer `index` (in the order of the sends), then lets the page run its
 * handlers. */
async function release(page: Page, index: number): Promise<void> {
  await page.evaluate((i) => (window as any).__held[i](), index);
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 50)));
}

const PERSONAL = "1".repeat(64);
const WORK = "2".repeat(64);
const VAULTS = [
  { id: PERSONAL, name: "Personal" },
  { id: WORK, name: "Work" },
];

const ALPHA = { ref: "a1", title: "Alpha", username: "alice@example.com", vaultName: "Personal" };
const BETA = { ref: "a2", title: "Beta", username: "bob@example.com", vaultName: "Work" };
const SITE = { origin: "https://a.example", frame: "f1", secure: true, accounts: [ALPHA, BETA] };
const READY = { kind: "ready", sites: [SITE] };
const NO_RESULTS = { results: [], truncated: false };

function pending(fields: Record<string, unknown>) {
  return {
    id: "p1",
    site: "a.example",
    kind: "new",
    username: "carol@example.com",
    vaults: VAULTS,
    candidates: [],
    siteAccounts: [],
    ...fields,
  };
}

const NOT_RUNNING = "p2pass is not running. Start p2pass, then open this popup again.";
const NO_VAULTS =
  "This browser has no vaults. Choose vaults in p2pass, Settings, Connected apps.";

test("not_running_state", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "not-running", sites: [] } });
  await expect(page.getByText(NOT_RUNNING, { exact: true })).toBeVisible();
  await expect(page.getByRole("button")).toHaveCount(0);
  expect(ofType(await sent(page), "PopupState")).toEqual([{ type: "PopupState", tab: 7 }]);
});

test("state_without_answer_shows_not_running", async ({ page, pageErrors: _ }) => {
  // The background answers `undefined` when it failed.
  await open(page, { state: undefined });
  await expect(page.getByText(NOT_RUNNING, { exact: true })).toBeVisible();
});

test("state_for_active_tab_without_query", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "pairing", sites: [] } }, "");
  await expect(page.getByText("Confirm in p2pass", { exact: true })).toBeVisible();
  expect(ofType(await sent(page), "PopupState")).toEqual([{ type: "PopupState", tab: 99 }]);
});

test("not_paired_state_connects", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "not-paired", sites: [] } });
  await expect(page.getByText("Connect this browser to p2pass", { exact: true })).toBeVisible();
  const name = page.getByRole("textbox");
  await expect(name).toHaveValue("Chrome");
  await name.fill("Work laptop");
  await setAnswers(page, { state: { kind: "pairing", sites: [] } });
  await page.getByRole("button", { name: "Connect", exact: true }).click();
  // The pairing state comes from the state that the popup asks for after `PopupPair`.
  await expect(page.getByText("Confirm in p2pass", { exact: true })).toBeVisible();
  const messages = await sent(page);
  expect(ofType(messages, "PopupPair")).toEqual([{ type: "PopupPair", label: "Work laptop" }]);
  expect(ofType(messages, "PopupState").length).toBe(2);
  expect(ofType(messages, "close")).toEqual([]);
});

test("pairing_state", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "pairing", sites: [] } });
  await expect(page.getByText("Confirm in p2pass", { exact: true })).toBeVisible();
  await expect(page.getByRole("button")).toHaveCount(0);
});

test("locked_state_unlocks", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "locked", sites: [] } });
  await expect(page.getByText("p2pass is locked", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Unlock p2pass", exact: true }).click();
  await expect.poll(async () => ofType(await sent(page), "PopupShowApp")).toEqual([
    { type: "PopupShowApp" },
  ]);
});

test("locked_with_waiting_pending", async ({ page, pageErrors: _ }) => {
  const waiting = pending({ kind: "waiting", vaults: [] });
  await open(page, { state: { kind: "locked", sites: [], pending: waiting } });
  await expect(
    page.getByText("Unlock p2pass to save the login for a.example.", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("p2pass is locked", { exact: true })).toBeVisible();
  const unlock = page.getByRole("button", { name: "Unlock p2pass", exact: true });
  await expect(unlock).toHaveCount(1);
  await unlock.click();
  await expect.poll(async () => ofType(await sent(page), "PopupShowApp").length).toBe(1);
});

test("no_vaults_state_opens_app", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "no-vaults", sites: [] } });
  await expect(page.getByText(NO_VAULTS, { exact: true })).toBeVisible();
  await expect(page.getByRole("button")).toHaveCount(1);
  await page.getByRole("button").click();
  await expect.poll(async () => ofType(await sent(page), "PopupShowApp").length).toBe(1);
});

test("ready_state_lists_site_accounts", async ({ page, pageErrors: _ }) => {
  await open(page, { state: READY });
  await expect(page.getByText("a.example", { exact: true })).toBeVisible();
  const rows = page.locator(".account");
  await expect(rows).toHaveCount(2);
  for (const text of ["Alpha", "alice@example.com", "Personal"]) {
    await expect(rows.nth(0).getByText(text, { exact: true })).toBeVisible();
  }
  for (const text of ["Beta", "bob@example.com", "Work"]) {
    await expect(rows.nth(1).getByText(text, { exact: true })).toBeVisible();
  }
  await expect(page.getByText("Not secure (http)")).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toBeVisible();
  await rows.nth(1).click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  const messages = await sent(page);
  expect(ofType(messages, "PopupFill")).toEqual([{ type: "PopupFill", ref: "a2" }]);
  // The fill comes before the close.
  expect(messages.findIndex((m) => m.type === "PopupFill")).toBeLessThan(
    messages.findIndex((m) => m.type === "close"),
  );
});

test("failed_fill_asks_state_again", async ({ page, pageErrors: _ }) => {
  await open(page, { state: READY, done: { PopupFill: { ok: false } }, hold: ["PopupFill"] });
  const rows = page.locator(".site .account");
  await rows.nth(1).click();
  await expect.poll(() => held(page)).toBe(1);
  // The view is inert while the call runs: Chrome takes the focus away from it.
  await expect(rows.nth(1)).not.toBeFocused();
  await release(page, 0);
  await expect.poll(async () => ofType(await sent(page), "PopupState").length).toBe(2);
  expect(ofType(await sent(page), "close")).toEqual([]);
  // The focus goes back to the same account.
  await expect(rows.nth(1)).toBeFocused();
});

test("keyboard_fill", async ({ page, pageErrors: _ }) => {
  await open(page, { state: READY });
  const rows = page.locator(".account");
  await expect(rows.nth(0)).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(rows.nth(1)).toBeFocused();
  await page.keyboard.press("Enter");
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  expect(ofType(await sent(page), "PopupFill")).toEqual([{ type: "PopupFill", ref: "a2" }]);
});

test("no_site_accounts_focuses_search", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "ready", sites: [] } });
  await expect(page.getByRole("searchbox")).toBeFocused();
  await expect(page.locator(".account")).toHaveCount(0);
});

test("http_account_shows_not_secure", async ({ page, pageErrors: _ }) => {
  const http = { origin: "http://h.example", frame: "f2", secure: false, accounts: [BETA] };
  await open(page, { state: { kind: "ready", sites: [SITE, http] } });
  const groups = page.locator(".site");
  await expect(groups).toHaveCount(2);
  await expect(groups.nth(0).getByText("Not secure (http)", { exact: true })).toHaveCount(0);
  await expect(groups.nth(1).getByText("h.example", { exact: true })).toBeVisible();
  await expect(groups.nth(1).getByText("Not secure (http)", { exact: true })).toBeVisible();
});

test("search_result_for_other_site_offers_open_in_p2pass", async ({ page, pageErrors: _ }) => {
  const other = { ref: "a20", title: "Gamma", username: "gil", vaultName: "Work", fillable: false };
  const here = { ...ALPHA, fillable: true, secure: true };
  const plain = { ref: "a3", title: "Delta", username: "dan", vaultName: "Work", fillable: true,
    secure: false };
  await open(page, {
    state: READY,
    search: { a: [{ results: [here, other, plain], truncated: false }] },
  });
  await page.getByRole("searchbox").fill("a");
  const results = page.locator(".result");
  await expect(results).toHaveCount(3);
  // A result of a site of the tab fills; it shows no other text.
  await expect(results.nth(0).getByText("Not for this site")).toHaveCount(0);
  await expect(results.nth(0).getByText("Open in p2pass")).toHaveCount(0);
  await expect(results.nth(0).getByText("Not secure (http)")).toHaveCount(0);
  await expect(results.nth(1).getByText("Gamma", { exact: true })).toBeVisible();
  await expect(results.nth(1).getByText("Not for this site", { exact: true })).toBeVisible();
  await expect(results.nth(2).getByText("Not secure (http)", { exact: true })).toBeVisible();
  await results.nth(1).getByRole("button", { name: "Open in p2pass", exact: true }).click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  const messages = await sent(page);
  expect(ofType(messages, "PopupSearch")).toEqual([{ type: "PopupSearch", query: "a" }]);
  expect(ofType(messages, "PopupOpenEntry")).toEqual([{ type: "PopupOpenEntry", ref: "a20" }]);
  expect(ofType(messages, "PopupFill")).toEqual([]);
});

test("fillable_search_result_fills", async ({ page, pageErrors: _ }) => {
  const here = { ...BETA, fillable: true, secure: true };
  await open(page, { state: READY, search: { bob: [{ results: [here], truncated: false }] } });
  await page.getByRole("searchbox").fill("bob");
  await page.locator(".result").nth(0).click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  expect(ofType(await sent(page), "PopupFill")).toEqual([{ type: "PopupFill", ref: "a2" }]);
});

test("search_is_sent_again_after_each_state_answer", async ({ page, pageErrors: _ }) => {
  // The background gives an empty result while a state call runs and after a push.
  const result = { ...ALPHA, ref: "a9", fillable: true, secure: true };
  const found = { results: [result], truncated: false };
  await open(page, { state: READY, search: { alp: [NO_RESULTS, found] } });
  await page.getByRole("searchbox").fill("alp");
  await expect.poll(async () => ofType(await sent(page), "PopupSearch").length).toBe(1);
  await expect(page.locator(".result")).toHaveCount(0);
  await refresh(page);
  await expect(page.locator(".result")).toHaveCount(1);
  const messages = await sent(page);
  expect(ofType(messages, "PopupState").length).toBe(2);
  expect(ofType(messages, "PopupSearch")).toEqual([
    { type: "PopupSearch", query: "alp" },
    { type: "PopupSearch", query: "alp" },
  ]);
  await expect(page.getByRole("searchbox")).toHaveValue("alp");
});

test("locked_state_replaces_accounts", async ({ page, pageErrors: _ }) => {
  const found = { results: [{ ...BETA, fillable: true, secure: true }], truncated: false };
  const prompt = pending({ lastVault: WORK });
  await open(page, { state: { ...READY, pending: prompt }, search: { b: [found] } });
  await page.getByRole("searchbox").fill("b");
  await expect(page.locator(".result")).toHaveCount(1);
  await expect(page.locator(".account")).toHaveCount(3);
  await page.getByRole("textbox", { name: "Username" }).fill("typed@example.com");

  await setAnswers(page, { state: { kind: "locked", sites: [] } });
  await refresh(page);
  await expect(page.getByText("p2pass is locked", { exact: true })).toBeVisible();
  await expect(page.locator(".account")).toHaveCount(0);
  await expect(page.locator(".result")).toHaveCount(0);
  await expect(page.locator(".prompt")).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toBeHidden();

  // After the unlock, nothing of before the lock comes back.
  await setAnswers(page, { state: { ...READY, pending: prompt } });
  await refresh(page);
  await expect(page.locator(".site .account")).toHaveCount(2);
  await expect(page.getByRole("searchbox")).toHaveValue("");
  await expect(page.locator(".result")).toHaveCount(0);
  await expect(page.getByRole("textbox", { name: "Username" })).toHaveValue("carol@example.com");
});

test("refresh_keeps_typed_values", async ({ page, pageErrors: _ }) => {
  const prompt = pending({ lastVault: WORK });
  await open(page, { state: { ...READY, pending: prompt } });
  const username = page.getByRole("textbox", { name: "Username" });
  await page.getByRole("combobox").selectOption(PERSONAL);
  await username.fill("dora@example.com");
  await refresh(page);
  await expect.poll(async () => ofType(await sent(page), "PopupState").length).toBe(2);
  await expect(username).toHaveValue("dora@example.com");
  await expect(username).toBeFocused();
  await expect(page.getByRole("combobox")).toHaveValue(PERSONAL);
});

test("new_pending_shows_save_prompt", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { ...READY, pending: pending({ lastVault: WORK }) } });
  const prompt = page.locator(".prompt");
  await expect(prompt.getByText("Save login for a.example?", { exact: true })).toBeVisible();
  const username = prompt.getByRole("textbox", { name: "Username" });
  await expect(username).toHaveValue("carol@example.com");
  const vault = prompt.getByRole("combobox");
  await expect(vault).toHaveValue(WORK);
  await expect(vault.locator("option")).toHaveText(["Personal", "Work"]);
  await expect(prompt.getByRole("button", { name: "Not now", exact: true })).toBeVisible();
  // The prompt comes before the site's accounts, and the search after them.
  const order = await page.evaluate(() => {
    const at = (selector: string) => {
      const node = document.querySelector(selector);
      return node === null ? -1 : [...document.querySelectorAll("*")].indexOf(node);
    };
    return [at(".prompt"), at(".site"), at("input[type=search]")];
  });
  expect(order[0]).toBeGreaterThan(-1);
  expect(order).toEqual([...order].sort((a, b) => a - b));

  await username.fill("carol2");
  await prompt.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  expect(ofType(await sent(page), "PopupSave")).toEqual([
    { type: "PopupSave", id: "p1", vaultId: WORK, username: "carol2" },
  ]);
});

test("save_without_last_vault_selects_the_first", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { ...READY, pending: pending({}) } });
  await expect(page.locator(".prompt").getByRole("combobox")).toHaveValue(PERSONAL);
});

test("save_without_confirmed_write_asks_state_again", async ({ page, pageErrors: _ }) => {
  // `ok: false` after a lost answer: the write may have happened in p2pass.
  await open(page, {
    state: { ...READY, pending: pending({ lastVault: WORK }) },
    done: { PopupSave: { ok: false } },
  });
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(async () => ofType(await sent(page), "PopupState").length).toBe(2);
  expect(ofType(await sent(page), "close")).toEqual([]);
  await expect(page.locator("body")).not.toContainText(/not saved|failed|error/i);
});

test("typed_existing_username_switches_to_update", async ({ page, pageErrors: _ }) => {
  const siteAccounts = [
    { ref: "a10", title: "Alpha", username: "alice@example.com", vaultName: "Personal" },
    { ref: "a11", title: "Bob home", username: "bob@example.com", vaultName: "Personal" },
    { ref: "a12", title: "Bob work", username: "bob@example.com", vaultName: "Work" },
  ];
  await open(page, { state: { ...READY, pending: pending({ siteAccounts, lastVault: WORK }) } });
  const prompt = page.locator(".prompt");
  const username = prompt.getByRole("textbox", { name: "Username" });
  const save = prompt.getByRole("button", { name: "Save", exact: true });
  const update = prompt.getByRole("button", { name: "Update", exact: true });
  await expect(save).toBeVisible();
  await expect(update).toHaveCount(0);

  // One account with that exact username: the update prompt for it.
  await username.fill("alice@example.com");
  await expect(
    prompt.getByText("Update password for alice@example.com?", { exact: true }),
  ).toBeVisible();
  await expect(prompt.getByText("Save login for a.example?")).toHaveCount(0);
  await expect(save).toHaveCount(0);
  await expect(prompt.getByRole("combobox")).toBeHidden();
  await expect(prompt.getByText("a.example", { exact: true })).toBeVisible();
  await expect(prompt.getByText("Personal", { exact: true })).toBeVisible();
  await expect(update).toBeEnabled();

  // Not exactly equal: the save prompt again.
  await username.fill("Alice@example.com");
  await expect(save).toBeVisible();
  await expect(prompt.getByRole("combobox")).toHaveValue(WORK);

  // Two accounts: the user chooses one first.
  await username.fill("bob@example.com");
  await expect(
    prompt.getByText("Update password for bob@example.com?", { exact: true }),
  ).toBeVisible();
  const choices = prompt.getByRole("radio");
  await expect(choices).toHaveCount(2);
  await expect(update).toBeDisabled();
  await choices.nth(1).check();
  await update.click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  const messages = await sent(page);
  expect(ofType(messages, "PopupUpdate")).toEqual([{ type: "PopupUpdate", id: "p1", ref: "a12" }]);
  expect(ofType(messages, "PopupSave")).toEqual([]);
});

test("changed_pending_shows_update_prompt", async ({ page, pageErrors: _ }) => {
  const candidates = [
    { ref: "a30", title: "Alpha", username: "alice@example.com", vaultName: "Personal" },
  ];
  // The captured username is empty (a change page without a username field): the heading names
  // the stored username of the entry.
  const changed = pending({ kind: "changed", username: "", candidates, siteAccounts: candidates });
  await open(page, { state: { ...READY, pending: changed } });
  const prompt = page.locator(".prompt");
  await expect(
    prompt.getByText("Update password for alice@example.com?", { exact: true }),
  ).toBeVisible();
  await expect(prompt.getByText("a.example", { exact: true })).toBeVisible();
  await expect(prompt.getByText("Personal", { exact: true })).toBeVisible();
  await expect(prompt.getByText("alice@example.com", { exact: true })).toBeVisible();
  await expect(prompt.getByRole("textbox")).toHaveCount(0);
  await expect(prompt.getByRole("button", { name: "Update", exact: true })).toBeEnabled();
  await setAnswers(page, { state: READY });
  await prompt.getByRole("button", { name: "Not now", exact: true }).click();
  await expect.poll(async () => ofType(await sent(page), "PopupState").length).toBe(2);
  const messages = await sent(page);
  expect(ofType(messages, "PopupNotNow")).toEqual([{ type: "PopupNotNow", id: "p1" }]);
  expect(ofType(messages, "close")).toEqual([]);
  // The prompt is gone, and with it the focused button: the focus goes to the search field,
  // never to an account that the user did not choose.
  await expect(page.locator(".prompt")).toHaveCount(0);
  await expect(page.getByRole("searchbox")).toBeFocused();
});

test("changed_pending_with_several_candidates_needs_a_choice", async ({ page, pageErrors: _ }) => {
  const candidates = [
    { ref: "a40", title: "Alpha", username: "alice@example.com", vaultName: "Personal" },
    { ref: "a41", title: "Alpha", username: "alice@example.com", vaultName: "Work" },
  ];
  const changed = pending({ kind: "changed", username: "alice@example.com", candidates });
  await open(page, { state: { ...READY, pending: changed } });
  const prompt = page.locator(".prompt");
  await expect(
    prompt.getByText("Update password for alice@example.com?", { exact: true }),
  ).toBeVisible();
  const update = prompt.getByRole("button", { name: "Update", exact: true });
  await expect(update).toBeDisabled();
  await prompt.getByRole("radio").nth(0).check();
  await update.click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  expect(ofType(await sent(page), "PopupUpdate")).toEqual([
    { type: "PopupUpdate", id: "p1", ref: "a40" },
  ]);
});

test("values_render_as_text", async ({ page, pageErrors: _ }) => {
  const markup = '<img src="x" onerror="window.__ran = true">';
  const account = { ref: "a1", title: markup, username: `<b>${markup}</b>`, vaultName: markup };
  const site = { origin: "https://a.example", frame: "f1", secure: true, accounts: [account] };
  const prompt = pending({ site: markup, username: markup, vaults: [{ id: WORK, name: markup }] });
  await open(page, { state: { kind: "ready", sites: [site], pending: prompt } });
  await expect(page.getByText(`Save login for ${markup}?`, { exact: true })).toBeVisible();
  await expect(page.locator(".account").getByText(markup, { exact: true }).first()).toBeVisible();
  await expect(page.locator("img, b")).toHaveCount(0);
  expect(await page.evaluate(() => (window as any).__ran)).toBeUndefined();
});

test("ignores_other_messages", async ({ page, pageErrors: _ }) => {
  await open(page, { state: READY });
  await expect(page.locator(".account")).toHaveCount(2);
  const returned = await page.evaluate(() => {
    const w = window as any;
    // A content script's broadcast reaches the popup too; a `Refresh` from a tab is not the
    // background's.
    return [
      ...w.__deliver({ type: "Captured", username: "u", password: "p", current_password: null }),
      ...w.__deliver({ type: "Refresh" }, { id: "p2pass-test", tab: { id: 7 } }),
      ...w.__deliver({ type: "Refresh" }, { id: "another-extension" }),
    ];
  });
  expect(returned.filter((value) => value === true)).toEqual([]);
  await page.waitForTimeout(100);
  const messages = await sent(page);
  expect(ofType(messages, "PopupState").length).toBe(1);
  expect(ofType(messages, "responded")).toEqual([]);
});

test("older_state_answer_is_not_shown", async ({ page, pageErrors: _ }) => {
  await open(page, { state: READY, hold: ["PopupState"] });
  await expect.poll(() => held(page)).toBe(1);
  await setAnswers(page, { state: { kind: "locked", sites: [] } });
  await refresh(page);
  await expect.poll(() => held(page)).toBe(2);
  await release(page, 1);
  await expect(page.getByText("p2pass is locked", { exact: true })).toBeVisible();
  // The answer of the first call comes last: its accounts are of an older state.
  await release(page, 0);
  await expect(page.locator(".account")).toHaveCount(0);
  await expect(page.getByText("p2pass is locked", { exact: true })).toBeVisible();
});

test("older_search_answer_is_not_shown", async ({ page, pageErrors: _ }) => {
  const forA = { results: [{ ...ALPHA, fillable: true, secure: true }], truncated: false };
  const forAb = { results: [{ ...BETA, fillable: true, secure: true }], truncated: false };
  await open(page, { state: READY, search: { a: [forA], ab: [forAb] } });
  await expect(page.locator(".account")).toHaveCount(2);
  await setAnswers(page, { hold: ["PopupSearch"] });
  const box = page.getByRole("searchbox");
  await box.fill("a");
  await expect.poll(() => held(page)).toBe(1);
  await box.fill("ab");
  // One search at a time: "ab" waits for the answer to "a".
  await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 50)));
  expect(ofType(await sent(page), "PopupSearch")).toEqual([{ type: "PopupSearch", query: "a" }]);
  await release(page, 0);
  await expect.poll(() => held(page)).toBe(2);
  // The answer to "a" came after "ab" was typed: it is not shown.
  await expect(page.locator(".result")).toHaveCount(0);
  await release(page, 1);
  await expect(page.locator(".result")).toHaveCount(1);
  await expect(page.locator(".result").getByText("Beta", { exact: true })).toBeVisible();
});

test("second_action_during_a_call_sends_nothing", async ({ page, pageErrors: _ }) => {
  await open(page, {
    state: { ...READY, pending: pending({ lastVault: WORK }) },
    hold: ["PopupSave"],
  });
  const save = page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  await expect.poll(() => held(page)).toBe(1);
  // The view is inert while the call runs; a click from a script reaches a button anyway.
  await expect(page.locator("#state")).toHaveJSProperty("inert", true);
  await save.evaluate((node: HTMLElement) => node.click());
  await page.locator(".account").first().evaluate((node: HTMLElement) => node.click());
  let messages = await sent(page);
  expect(ofType(messages, "PopupSave").length).toBe(1);
  expect(ofType(messages, "PopupFill")).toEqual([]);
  await release(page, 0);
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  messages = await sent(page);
  expect(ofType(messages, "PopupSave").length).toBe(1);
  expect(ofType(messages, "PopupFill")).toEqual([]);
});

test("refresh_keeps_focus_on_the_focused_account", async ({ page, pageErrors: _ }) => {
  await open(page, { state: READY });
  const rows = page.locator(".site .account");
  await expect(rows.nth(0)).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(rows.nth(1)).toBeFocused();
  await setAnswers(page, { state: renumbered(READY) });
  await refreshed(page);
  await expect(rows.nth(1)).toBeFocused();
  await pressEnter(page);
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  expect(ofType(await sent(page), "PopupFill")).toEqual([{ type: "PopupFill", ref: "b2" }]);
});

test("refresh_keeps_focus_on_a_prompt_button", async ({ page, pageErrors: _ }) => {
  const candidates = [
    { ref: "a30", title: "Alpha", username: "alice@example.com", vaultName: "Personal" },
  ];
  const state = { ...READY, pending: pending({ kind: "changed", candidates }) };
  await open(page, { state });
  const prompt = page.locator(".prompt");
  const notNow = prompt.getByRole("button", { name: "Not now", exact: true });
  const update = prompt.getByRole("button", { name: "Update", exact: true });
  await notNow.focus();
  await setAnswers(page, { state: renumbered(state) });
  await refreshed(page);
  await expect(notNow).toBeFocused();
  await update.focus();
  await refreshed(page);
  await expect(update).toBeFocused();
  await pressEnter(page);
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  const messages = await sent(page);
  expect(ofType(messages, "PopupUpdate")).toEqual([{ type: "PopupUpdate", id: "p1", ref: "b30" }]);
  expect(ofType(messages, "PopupFill")).toEqual([]);
  expect(ofType(messages, "PopupNotNow")).toEqual([]);
});

test("refresh_moves_focus_from_a_result_to_the_search_field", async ({ page, pageErrors: _ }) => {
  const found = { results: [{ ...BETA, fillable: true, secure: true }], truncated: false };
  await open(page, { state: READY, search: { b: [found] } });
  await page.getByRole("searchbox").fill("b");
  const result = page.locator(".result");
  await expect(result).toHaveCount(1);
  await result.focus();
  // The results of the old state go away with its refs.
  await setAnswers(page, { state: renumbered(READY) });
  await refreshed(page);
  await expect(page.getByRole("searchbox")).toBeFocused();
  await pressEnter(page);
  const messages = await sent(page);
  expect(ofType(messages, "PopupFill")).toEqual([]);
  expect(ofType(messages, "close")).toEqual([]);
});

test("refresh_keeps_the_chosen_entry", async ({ page, pageErrors: _ }) => {
  const candidates = [
    { ref: "a40", title: "Alpha", username: "alice@example.com", vaultName: "Personal" },
    { ref: "a41", title: "Alpha", username: "alice@example.com", vaultName: "Work" },
  ];
  const state = { ...READY, pending: pending({ kind: "changed", candidates }) };
  await open(page, { state });
  const prompt = page.locator(".prompt");
  const choices = prompt.getByRole("radio");
  await choices.nth(1).check();
  await expect(choices.nth(1)).toBeFocused();
  await setAnswers(page, { state: renumbered(state) });
  await refreshed(page);
  await expect(choices.nth(1)).toBeChecked();
  await expect(choices.nth(0)).not.toBeChecked();
  await expect(choices.nth(1)).toBeFocused();
  await pressEnter(page);
  expect(ofType(await sent(page), "PopupFill")).toEqual([]);
  await prompt.getByRole("button", { name: "Update", exact: true }).click();
  await expect.poll(async () => ofType(await sent(page), "close").length).toBe(1);
  expect(ofType(await sent(page), "PopupUpdate")).toEqual([
    { type: "PopupUpdate", id: "p1", ref: "b41" },
  ]);
});

test("later_view_never_focuses_a_fill_control", async ({ page, pageErrors: _ }) => {
  await open(page, { state: { kind: "locked", sites: [] } });
  await expect(page.getByText("p2pass is locked", { exact: true })).toBeVisible();
  // p2pass is unlocked while the popup is open.
  await setAnswers(page, { state: READY });
  await refreshed(page);
  await expect(page.locator(".site .account")).toHaveCount(2);
  await expect(page.getByRole("searchbox")).toBeFocused();
  await pressEnter(page);
  expect(ofType(await sent(page), "PopupFill")).toEqual([]);
});

test("differing_usernames_show_no_heading_until_a_choice", async ({ page, pageErrors: _ }) => {
  // An empty captured username with a current password: the candidates' usernames differ.
  const candidates = [
    { ref: "a50", title: "Alpha", username: "alice@example.com", vaultName: "Personal" },
    { ref: "a51", title: "Bob", username: "bob@example.com", vaultName: "Work" },
  ];
  await open(page, {
    state: { ...READY, pending: pending({ kind: "changed", username: "", candidates }) },
  });
  const prompt = page.locator(".prompt");
  await expect(prompt.getByRole("radio")).toHaveCount(2);
  await expect(prompt.getByText(/Update password for/)).toHaveCount(0);
  await expect(prompt.getByText("a.example", { exact: true })).toBeVisible();
  await prompt.getByRole("radio").nth(1).check();
  await expect(
    prompt.getByText("Update password for bob@example.com?", { exact: true }),
  ).toBeVisible();
});

test("entry_without_username_is_named_by_its_title", async ({ page, pageErrors: _ }) => {
  const router = { ref: "a60", title: "Router", username: "", vaultName: "Personal" };
  const modem = { ref: "a61", title: "Modem", username: "", vaultName: "Work" };
  const one = pending({ kind: "changed", username: "", candidates: [router] });
  await open(page, { state: { ...READY, pending: one } });
  const prompt = page.locator(".prompt");
  await expect(prompt.getByText("Update password for Router?", { exact: true })).toBeVisible();

  const two = pending({ id: "p2", kind: "changed", username: "", candidates: [router, modem] });
  await setAnswers(page, { state: { ...READY, pending: two } });
  await refreshed(page);
  await expect(prompt.getByRole("radio")).toHaveCount(2);
  await expect(prompt.getByText(/Update password for/)).toHaveCount(0);
  await prompt.getByRole("radio").nth(1).check();
  await expect(prompt.getByText("Update password for Modem?", { exact: true })).toBeVisible();
});
