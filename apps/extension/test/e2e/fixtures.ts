// The fixture of the end-to-end tests with the loaded extension (design 2026-11-19 §10.5). Each test
// gets its own Chromium with a new profile directory, the unpacked extension of `dist/` and a mock
// native host (`mock-host.mjs`) with its own scenario. The browser is Playwright's full Chromium
// build (`channel: "chromium"`) in the new headless mode, which runs extensions; the headless shell
// of the other specs does not.
//
// The native messaging host manifest goes into `<profile>/NativeMessagingHosts/`: with a custom
// `--user-data-dir`, Chromium on macOS reads the user-level manifests there (task 16 report: with
// the file there the host starts, without it Chromium answers "Specified native messaging host not
// found."). Nothing is written outside the test's own temporary directory, which is removed after
// the test.
//
// The fixture server (`server.ts`) serves the sites; Chromium maps `*.example` to it, and the test
// certificate is accepted in this context only (`ignoreHTTPSErrors`).
//
// After the test, the fixture checks: no error in a page, a popup or the service worker; every
// frame that the mock host got was a request of design §5; no mock host process is left.
import { existsSync } from "node:fs";
import { appendFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  type BrowserContext,
  type CDPSession,
  type ConsoleMessage,
  type Page,
  type Worker,
  test as base,
  chromium,
  expect,
} from "@playwright/test";

export const EXTENSION_ID = "ipogbahaohkgnnafjleojnlmaedbnlbe";
const HOST_NAME = "dk.fremvaerk.p2pass";
const EXTENSION_ORIGIN = `chrome-extension://${EXTENSION_ID}`;
export const POPUP_URL = `${EXTENSION_ORIGIN}/popup.html`;
const BACKGROUND_URL = `${EXTENSION_ORIGIN}/background.js`;
const DIST = fileURLToPath(new URL("../../dist/", import.meta.url));
const MOCK_HOST = fileURLToPath(new URL("./mock-host.sh", import.meta.url));
if (!existsSync(join(DIST, "manifest.json"))) {
  throw new Error("dist/ is missing: run `npm run build` first");
}

export const TOKEN = "5e".repeat(32);
export const CLIENT_ID = "c1".repeat(16);
export const PERSONAL = "1".repeat(64);
export const WORK = "2".repeat(64);

export type VaultRow = { vault_id: string; name: string };
/** A Login of the mock host. It matches only the exact origins in `origins`. */
export type Login = {
  vault_id: string;
  entry_id: string;
  title: string;
  username: string;
  password: string;
  origins: string[];
};
/** The answers of the mock host (`mock-host.mjs`). */
export type Scenario = {
  /** `exit`: each process exits at once (p2pass is not running). */
  start: "run" | "exit";
  /** The token that `Pair` gives and that the requests must carry; any other gets `Unpaired`. */
  token: string;
  clientId: string;
  pair: "Paired" | "Denied";
  locked: boolean;
  vaults: VaultRow[];
  logins: Login[];
  /** The time before the answer of a request type, in ms. */
  delays?: Record<string, number>;
  /** The request types whose answers wait for `MockHost.release`. */
  hold?: string[];
  /** The request type at which the process exits without an answer, and later processes exit at
   * once (the app quit). */
  quitOn?: string;
};

const DEFAULT_SCENARIO: Scenario = {
  start: "run",
  token: TOKEN,
  clientId: CLIENT_ID,
  pair: "Paired",
  locked: false,
  vaults: [
    { vault_id: PERSONAL, name: "Personal" },
    { vault_id: WORK, name: "Work" },
  ],
  logins: [],
};

export type LogLine = { pid: number; event: string; message?: any };

/** A message that the background got, as Chrome's sender named it (no field value but the page
 * state's flag and the popup's tab; `Captured` only by its type). */
export type Seen = {
  type: "RegisterFrame" | "PageState" | "Captured" | "PopupState";
  visible?: boolean;
  tab?: number;
  tabId?: number;
  frameId?: number;
  documentId?: string;
  documentLifecycle?: string;
  url?: string;
};

const ENDED = new Set(["eof", "quit", "bad"]);

/** The mock host's scenario, its log and its control file. */
export class MockHost {
  readonly dir: string;
  #scenario: Scenario = DEFAULT_SCENARIO;

  constructor(dir: string) {
    this.dir = dir;
  }

  get scenarioPath(): string {
    return join(this.dir, "scenario.json");
  }

  /** Changes the scenario; a running process takes it at its next message. */
  async set(changes: Partial<Scenario>): Promise<void> {
    this.#scenario = { ...this.#scenario, ...changes };
    const next = `${this.scenarioPath}.next`;
    await writeFile(next, JSON.stringify(this.#scenario));
    await rename(next, this.scenarioPath);
  }

  async log(): Promise<LogLine[]> {
    const path = join(this.dir, "log.jsonl");
    if (!existsSync(path)) {
      return [];
    }
    const text = await readFile(path, "utf8");
    return text
      .split("\n")
      .filter((line) => line !== "")
      .map((line) => JSON.parse(line) as LogLine);
  }

  async events(event: string): Promise<LogLine[]> {
    return (await this.log()).filter((line) => line.event === event);
  }

  /** The requests that the mock host got, of `type` or of every type, in order. */
  async requests(type?: string): Promise<Record<string, any>[]> {
    return (await this.events("in"))
      .map((line) => line.message as Record<string, any>)
      .filter((message) => type === undefined || message.type === type);
  }

  /** The answers and pushes that the mock host sent, of `type` or of every type, in order. */
  async sent(type?: string): Promise<Record<string, any>[]> {
    return (await this.events("out"))
      .map((line) => line.message as Record<string, any>)
      .filter((message) => type === undefined || message.type === type);
  }

  async waitForRequest(type: string): Promise<Record<string, any>> {
    await expect.poll(async () => (await this.requests(type)).length, { message: `a ${type} request` }).toBeGreaterThan(0);
    return (await this.requests(type)).at(-1)!;
  }

  /** The processes that started and did not end. */
  async live(): Promise<number[]> {
    const log = await this.log();
    const ended = new Set(log.filter((line) => ENDED.has(line.event)).map((line) => line.pid));
    return log.filter((line) => line.event === "start" && !ended.has(line.pid)).map((line) => line.pid);
  }

  /** Every process that ever ran (also those that exited at once). */
  async pids(): Promise<number[]> {
    return [...new Set((await this.log()).map((line) => line.pid))];
  }

  /** Sends the push `type` on the open connection (it waits for one). */
  async push(type: "Locked" | "Unlocked" | "AclChanged" | "Unpaired"): Promise<void> {
    await this.#control({ push: type });
  }

  /** Sends the held answers of the request type `type`. */
  async release(type: string): Promise<void> {
    await this.#control({ release: type });
  }

  async #control(command: Record<string, string>): Promise<void> {
    await expect.poll(async () => (await this.live()).length, { message: "a connected mock host" }).toBeGreaterThan(0);
    await appendFile(join(this.dir, "control.jsonl"), `${JSON.stringify(command)}\n`);
  }
}

/** The real popup of the toolbar button (`chrome.action.openPopup`). Playwright does not attach
 * to it, so it is driven over the browser's DevTools protocol. */
export class ActionPopup {
  /** Resolves when the popup closed. */
  readonly closed: Promise<void>;
  #cdp: CDPSession;
  #sessionId: string;
  #nextId = 1;
  #waiting = new Map<number, (message: any) => void>();

  private constructor(cdp: CDPSession, targetId: string, sessionId: string) {
    this.#cdp = cdp;
    this.#sessionId = sessionId;
    cdp.on("Target.receivedMessageFromTarget", (event) => {
      if (event.sessionId !== sessionId) {
        return;
      }
      const message = JSON.parse(event.message);
      const resolve = this.#waiting.get(message.id);
      if (resolve !== undefined) {
        this.#waiting.delete(message.id);
        resolve(message);
      }
    });
    this.closed = new Promise((resolve) => {
      cdp.on("Target.targetDestroyed", (event) => {
        if (event.targetId === targetId) {
          resolve();
        }
      });
    });
  }

  static async open(context: BrowserContext, worker: Worker): Promise<ActionPopup> {
    const browser = context.browser();
    if (browser === null) {
      throw new Error("the context has no browser");
    }
    const cdp = await browser.newBrowserCDPSession();
    await cdp.send("Target.setDiscoverTargets", { discover: true });
    await worker.evaluate(() => chrome.action.openPopup());
    let targetId: string | undefined;
    await expect
      .poll(async () => {
        const { targetInfos } = await cdp.send("Target.getTargets");
        targetId = targetInfos.find((info) => info.type === "page" && info.url.startsWith(POPUP_URL))?.targetId;
        return targetId !== undefined;
      }, { message: "the action popup" })
      .toBe(true);
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: targetId!, flatten: false });
    return new ActionPopup(cdp, targetId!, sessionId);
  }

  /** The value of `expression` in the popup (a promise is awaited). */
  async evaluate<T>(expression: string): Promise<T> {
    const id = this.#nextId++;
    const answer = new Promise<any>((resolve) => this.#waiting.set(id, resolve));
    await this.#cdp.send("Target.sendMessageToTarget", {
      sessionId: this.#sessionId,
      message: JSON.stringify({ id, method: "Runtime.evaluate", params: { expression, awaitPromise: true, returnByValue: true } }),
    });
    const message = await answer;
    if (message.error !== undefined || message.result.exceptionDetails !== undefined) {
      throw new Error(`popup evaluate failed: ${JSON.stringify(message.error ?? message.result.exceptionDetails.text)}`);
    }
    return message.result.result.value as T;
  }
}

/** The extension's content script world in the main frame of a page, over the DevTools protocol:
 * the isolated world whose name is the extension's name. */
export type ContentWorld = {
  /** `{ value }`, or `{ error }` with the first line of the thrown error's description. */
  evaluate(expression: string): Promise<{ value?: unknown; error?: string }>;
  detach(): Promise<void>;
};

/** One test's browser with the extension, and its mock host. */
export class Extension {
  readonly root: string;
  readonly profile: string;
  readonly mock: MockHost;
  /** Errors of pages, popups and the service worker; the fixture expects none. */
  readonly errors: string[] = [];
  /** The same while the browser closes (`restart`, the end of the test); not checked. When
   * Chrome closes the tabs at its shutdown, the worker's write of the pending saves for a closed
   * tab fails ("p2pass: the pending saves could not be stored"): the session storage goes away
   * with the browser. */
  readonly shutdownErrors: string[] = [];
  /** The same from a forced worker stop until the worker runs again; not checked. A write of the
   * worker that the stop cuts off fails with that same error (Chrome itself stops only an idle
   * worker). */
  readonly stopErrors: string[] = [];
  #closing = false;
  #stopping = false;
  context!: BrowserContext;
  #stopped = new WeakSet<Worker>();
  #heard = new WeakSet<Worker>();

  private constructor(root: string) {
    this.root = root;
    this.profile = join(root, "profile");
    this.mock = new MockHost(join(root, "mock"));
  }

  static async launch(root: string): Promise<Extension> {
    const ext = new Extension(root);
    await mkdir(ext.mock.dir, { recursive: true });
    await ext.mock.set({});
    await mkdir(join(ext.profile, "NativeMessagingHosts"), { recursive: true });
    const manifest = {
      name: HOST_NAME,
      description: "p2pass end-to-end test mock host",
      path: MOCK_HOST,
      type: "stdio",
      allowed_origins: [`${EXTENSION_ORIGIN}/`],
    };
    await writeFile(join(ext.profile, "NativeMessagingHosts", `${HOST_NAME}.json`), JSON.stringify(manifest));
    await ext.#launch();
    return ext;
  }

  async #launch(): Promise<void> {
    const env: Record<string, string> = {};
    for (const [key, value] of Object.entries(process.env)) {
      if (value !== undefined) {
        env[key] = value;
      }
    }
    env.P2PASS_MOCK_SCENARIO = this.mock.scenarioPath;
    env.P2PASS_MOCK_NODE = process.execPath;
    this.context = await chromium.launchPersistentContext(this.profile, {
      channel: "chromium",
      headless: true,
      ignoreHTTPSErrors: true,
      env,
      // Playwright's default `--disable-extensions` lets only the `--load-extension` load through:
      // a reload of the extension (`chrome.developerPrivate.reload`) then leaves it disabled.
      // `--disable-extensions-except` still allows only this extension.
      ignoreDefaultArgs: ["--disable-extensions"],
      args: [
        `--disable-extensions-except=${DIST}`,
        `--load-extension=${DIST}`,
        "--host-resolver-rules=MAP *.example 127.0.0.1",
      ],
    });
    this.context.on("weberror", (error) => this.#note(`page: ${error.error().message}`));
    await this.watchMessages();
  }

  /** Closes the browser and starts it again with the same profile. */
  async restart(): Promise<void> {
    await this.close();
    this.#closing = false;
    await this.#launch();
  }

  async close(): Promise<void> {
    this.#closing = true;
    await this.context.close();
  }

  #note(error: string): void {
    (this.#closing ? this.shutdownErrors : this.#stopping ? this.stopErrors : this.errors).push(error);
  }

  /** The running service worker of the extension (it waits for one). */
  async worker(): Promise<Worker> {
    const live = () =>
      this.context.serviceWorkers().find((w) => w.url() === BACKGROUND_URL && !this.#stopped.has(w));
    await expect.poll(() => live() !== undefined, { message: "a running service worker", timeout: 10_000 }).toBe(true);
    const worker = live()!;
    if (!this.#heard.has(worker)) {
      this.#heard.add(worker);
      worker.on("console", (message: ConsoleMessage) => {
        if (message.type() === "error" || message.type() === "warning") {
          this.#note(`service worker: ${message.text()}`);
        }
      });
    }
    return worker;
  }

  /** Stops the service worker through the DevTools protocol (`ServiceWorker.stopAllWorkers`), as
   * Chrome stops an idle one, and returns when it stopped. The next extension event starts it
   * again: `restarted` resolves when it runs again. Playwright keeps the old worker handle for a
   * while after a stop (its evaluate then never returns), so a test does not use `worker()` until
   * `restarted`. */
  async stopWorker(): Promise<{ restarted: Promise<void> }> {
    const old = await this.worker();
    const page = this.context.pages()[0] ?? (await this.context.newPage());
    const cdp = await this.context.newCDPSession(page);
    let status = "";
    const changed: (() => void)[] = [];
    cdp.on("ServiceWorker.workerVersionUpdated", (event) => {
      const version = event.versions.find((v) => v.scriptURL === BACKGROUND_URL);
      if (version !== undefined) {
        status = version.runningStatus;
        for (const fn of changed.splice(0)) {
          fn();
        }
      }
    });
    const reach = (want: string) =>
      new Promise<void>((resolve) => {
        const check = () => (status === want ? resolve() : changed.push(check));
        check();
      });
    await cdp.send("ServiceWorker.enable");
    this.#stopping = true;
    await cdp.send("ServiceWorker.stopAllWorkers");
    await reach("stopped");
    this.#stopped.add(old);
    const restarted = reach("running").finally(() => {
      this.#stopping = false;
      cdp.detach().catch(() => {});
    });
    return { restarted };
  }

  /** Records, in the running service worker, the content scripts' messages (on their
   * `p2pass-content` ports) and the popup's `PopupState` (a runtime message) with Chrome's sender
   * data (`seen`; for a port, the sender of its connect). A new worker starts without it. */
  async watchMessages(): Promise<void> {
    const worker = await this.worker();
    await worker.evaluate(() => {
      const g = globalThis as any;
      if (g.__p2passSeen !== undefined) {
        return;
      }
      g.__p2passSeen = [];
      const record = (message: any, sender: chrome.runtime.MessageSender | undefined) => {
        const type = message?.type;
        g.__p2passSeen.push({
          type,
          visible: type === "PageState" ? message.has_password_field : undefined,
          tab: type === "PopupState" ? message.tab : undefined,
          tabId: sender?.tab?.id,
          frameId: sender?.frameId,
          documentId: sender?.documentId,
          documentLifecycle: sender?.documentLifecycle,
          url: sender?.url,
        });
      };
      chrome.runtime.onConnect.addListener((port) => {
        if (port.name !== "p2pass-content") {
          return;
        }
        port.onMessage.addListener((message: any) => {
          if (["RegisterFrame", "PageState", "Captured"].includes(message?.type)) {
            record(message, port.sender);
          }
        });
      });
      chrome.runtime.onMessage.addListener((message: any, sender: chrome.runtime.MessageSender) => {
        if (message?.type === "PopupState") {
          record(message, sender);
        }
      });
    });
  }

  /** Reloads the extension as the reload arrow of `chrome://extensions` does (with developer mode
   * on, as an unpacked extension needs it) and returns when its new service worker runs, with
   * `watchMessages` in it. The open tabs keep their old content script, which can no longer reach
   * the extension. */
  async reloadExtension(): Promise<void> {
    const old = await this.worker();
    const page = await this.context.newPage();
    try {
      await page.goto("chrome://extensions/");
      await page.evaluate(async (id) => {
        const dev = (globalThis as any).chrome.developerPrivate;
        await dev.updateProfileConfiguration({ inDeveloperMode: true });
        await dev.reload(id, { failQuietly: true });
      }, EXTENSION_ID);
    } finally {
      await page.close();
    }
    this.#stopped.add(old);
    await this.watchMessages();
  }

  /** Whether a content script of the running extension has started in the top frame of `tabId`
   * (the marker of `content/main.ts` in the extension's isolated world). */
  async contentStarted(tabId: number): Promise<boolean> {
    const results = await (await this.worker()).evaluate(
      (tab) =>
        chrome.scripting.executeScript({
          target: { tabId: tab },
          func: () => (globalThis as any)[Symbol.for("p2pass.content")] === true,
        }),
      tabId,
    );
    return results[0]?.result === true;
  }

  /** Records, in the running worker, every `chrome.action.setBadgeText` call (`badgeCalls`). A
   * new worker starts without it. */
  async recordBadges(): Promise<void> {
    await (await this.worker()).evaluate(() => {
      const g = globalThis as any;
      if (g.__p2passBadges !== undefined) {
        return;
      }
      g.__p2passBadges = [];
      const set = chrome.action.setBadgeText.bind(chrome.action);
      chrome.action.setBadgeText = ((details: chrome.action.BadgeTextDetails) => {
        g.__p2passBadges.push({ tabId: details.tabId, text: details.text });
        return set(details);
      }) as typeof chrome.action.setBadgeText;
    });
  }

  /** The recorded `setBadgeText` calls, in order; `null` when the worker has no recorder. */
  async badgeCalls(): Promise<{ tabId?: number; text: string }[] | null> {
    return (await this.worker()).evaluate(() => (globalThis as any).__p2passBadges ?? null);
  }

  async seen(): Promise<Seen[]> {
    return (await this.worker()).evaluate(() => (globalThis as any).__p2passSeen ?? []);
  }

  /** Waits for a seen message that `match` accepts, and gives it. */
  async waitSeen(match: (seen: Seen) => boolean, what: string): Promise<Seen> {
    let found: Seen | undefined;
    await expect
      .poll(async () => {
        found = (await this.seen()).find(match);
        return found !== undefined;
      }, { message: what })
      .toBe(true);
    return found!;
  }

  /** Waits until the top frame of `tabId` registered a login form, other than in the documents
   * `not`, and gives its document id: its content script is live. */
  async registered(tabId: number, not: string[] = []): Promise<string> {
    const seen = await this.waitSeen(
      (s) => s.type === "RegisterFrame" && s.tabId === tabId && s.frameId === 0 && !not.includes(s.documentId!),
      `the login form of tab ${tabId}`,
    );
    return seen.documentId!;
  }

  /** A new tab (with `url` loaded, else `about:blank`) and its tab id: the one tab that is new.
   * Without the `tabs` permission the extension sees the URL only of an http or https tab (its
   * host permissions), not of `about:blank`. */
  async newTab(url?: string): Promise<{ page: Page; tabId: number }> {
    const worker = await this.worker();
    const ids = () => worker.evaluate(() => chrome.tabs.query({}).then((tabs) => tabs.map((tab) => tab.id!)));
    const before = new Set(await ids());
    const page = await this.context.newPage();
    let added: number[] = [];
    await expect
      .poll(async () => {
        added = (await ids()).filter((id) => !before.has(id));
        return added.length;
      }, { message: "the new tab" })
      .toBe(1);
    if (url !== undefined) {
      await page.goto(url);
    }
    return { page, tabId: added[0] };
  }

  /** The popup as a page, `popup.html?tab=<tabId>`: the test-only target tab of Task 12. */
  async openPopup(tabId: number): Promise<Page> {
    const page = await this.context.newPage();
    page.on("console", (message) => {
      if (message.type() === "error" || message.type() === "warning") {
        this.#note(`popup: ${message.text()}`);
      }
    });
    await page.goto(`${POPUP_URL}?tab=${tabId}`);
    return page;
  }

  /** The real popup of the toolbar button, for the active tab of the window. */
  async openActionPopup(): Promise<ActionPopup> {
    return ActionPopup.open(this.context, await this.worker());
  }

  /** Stores the mock host's token and client id, as a `Paired` answer does. */
  async pair(): Promise<void> {
    await (await this.worker()).evaluate(
      ([token, clientId]) => chrome.storage.local.set({ token, client_id: clientId }),
      [TOKEN, CLIENT_ID],
    );
  }

  /** The stored token, or `null`. */
  async storedToken(): Promise<string | null> {
    return (await this.worker()).evaluate(() =>
      chrome.storage.local.get("token").then((items) => (items.token as string | undefined) ?? null),
    );
  }

  async badge(tabId: number): Promise<string> {
    return (await this.worker()).evaluate((id) => chrome.action.getBadgeText({ tabId: id }), tabId);
  }

  /** The tab ids that have a pending save (the stored state; no value of it leaves the worker). */
  async pendingTabs(): Promise<string[]> {
    return (await this.worker()).evaluate(() =>
      chrome.storage.session.get("pending").then((items) => Object.keys((items.pending as any)?.pending ?? {})),
    );
  }

  /** The visible flag of each frame of `tabId` in the stored page state table, by frame id. */
  async frameTable(tabId: number): Promise<Record<string, boolean>> {
    return (await this.worker()).evaluate(
      (id) =>
        chrome.storage.session.get("pending").then((items) => {
          const frames = (items.pending as any)?.frames?.[String(id)] ?? {};
          return Object.fromEntries(Object.entries(frames).map(([frame, report]: [string, any]) => [frame, report.visible]));
        }),
      tabId,
    );
  }

  /** The expiry alarm of the pending saves, or `null`. */
  async expiryAlarm(): Promise<{ periodInMinutes?: number } | null> {
    return (await this.worker()).evaluate(() =>
      chrome.alarms.get("pending-expiry").then((alarm) => (alarm === undefined ? null : { periodInMinutes: alarm.periodInMinutes })),
    );
  }

  /** The extension's content script world in the main frame of `page`. */
  async contentWorld(page: Page): Promise<ContentWorld> {
    const cdp = await this.context.newCDPSession(page);
    const contexts: { id: number; name: string; auxData?: { type?: string; isDefault?: boolean } }[] = [];
    cdp.on("Runtime.executionContextCreated", (event) => contexts.push(event.context as any));
    await cdp.send("Runtime.enable");
    const ours = () => contexts.find((c) => c.auxData?.type === "isolated" && c.name === "p2pass");
    await expect.poll(() => ours() !== undefined, { message: "the content script world" }).toBe(true);
    const contextId = ours()!.id;
    return {
      async evaluate(expression) {
        const result = await cdp.send("Runtime.evaluate", { contextId, expression, awaitPromise: true, returnByValue: true });
        if (result.exceptionDetails !== undefined) {
          const text = result.exceptionDetails.exception?.description ?? result.exceptionDetails.text;
          return { error: text.split("\n")[0] };
        }
        return { value: result.result.value };
      },
      detach: () => cdp.detach(),
    };
  }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export const test = base.extend<{ ext: Extension }>({
  ext: async ({}, use) => {
    const root = await mkdtemp(join(tmpdir(), "p2pass-ext-"));
    let ext: Extension | undefined;
    try {
      ext = await Extension.launch(root);
      await use(ext);
      await ext.close();
      expect(ext.errors, "errors in the pages, the popups and the service worker").toEqual([]);
      expect(await ext.mock.events("bad"), "frames that are not requests of design §5").toEqual([]);
      const pids = await ext.mock.pids();
      await expect.poll(() => pids.filter(alive), { message: "mock host processes left" }).toEqual([]);
    } finally {
      await ext?.context.close().catch(() => {});
      await rm(root, { recursive: true, force: true });
    }
  },
});

export { expect };
