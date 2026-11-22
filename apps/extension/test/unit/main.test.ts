// The service worker's wiring (`src/background/main.ts`) with a fake `chrome`. Each test installs
// a new fake and imports a new instance of the module (a query string), as at a worker start.
// Each test ends with no pending save, so that no decision timer of an old instance stays.
import assert from "node:assert/strict";
import { test } from "node:test";

const MAIN = new URL("../../src/background/main.ts", import.meta.url).href;
const OWN = "ipogbahaohkgnnafjleojnlmaedbnlbe";
const TOKEN = "ab".repeat(32);
const TAB = 7;

/** A fake of the `chrome` parts that main.ts uses. `calls` lists the calls of interest. */
function installChrome(options: { failSessionSet?: boolean; tabs?: { id?: number }[]; failScriptTab?: number } = {}) {
  const calls: any[] = [];
  const listeners: Record<string, any[]> = { message: [], connect: [], removed: [], alarm: [], installed: [] };
  const session: Record<string, unknown> = {};
  const local: Record<string, unknown> = { token: TOKEN, client_id: "33".repeat(16) };
  const alarms = new Map<string, any>();
  const natives: any[] = [];
  (globalThis as any).chrome = {
    runtime: {
      id: OWN,
      lastError: undefined,
      getURL: (path: string) => `chrome-extension://${OWN}/${path}`,
      onMessage: { addListener: (fn: any) => listeners.message.push(fn) },
      onConnect: { addListener: (fn: any) => listeners.connect.push(fn) },
      onInstalled: { addListener: (fn: any) => listeners.installed.push(fn) },
      sendMessage: async () => {
        throw new Error("Could not establish connection. Receiving end does not exist.");
      },
      connectNative: () => {
        const port: any = {
          sent: [] as any[],
          messageFns: [] as any[],
          disconnectFns: [] as any[],
          disconnected: false,
          onMessage: { addListener: (fn: any) => port.messageFns.push(fn) },
          onDisconnect: { addListener: (fn: any) => port.disconnectFns.push(fn) },
          postMessage: (message: any) => port.sent.push(JSON.parse(JSON.stringify(message))),
          disconnect: () => {
            port.disconnected = true;
          },
          receive: (message: any) => {
            for (const fn of port.messageFns) {
              fn(message, port);
            }
          },
        };
        natives.push(port);
        return port;
      },
    },
    storage: {
      local: {
        setAccessLevel: async () => {},
        get: async (key: string) => (key in local ? { [key]: local[key] } : {}),
        set: async (values: any) => void Object.assign(local, values),
        remove: async () => {},
      },
      session: {
        get: async (key: string) => (key in session ? { [key]: structuredClone(session[key]) } : {}),
        set: async (values: any) => {
          if (options.failSessionSet) {
            throw new Error("QUOTA_BYTES quota exceeded");
          }
          Object.assign(session, structuredClone(values));
        },
        remove: async (key: string) => {
          calls.push(["session.remove", key]);
          delete session[key];
        },
      },
    },
    tabs: {
      onRemoved: { addListener: (fn: any) => listeners.removed.push(fn) },
      sendMessage: async (...args: any[]) => {
        calls.push(["tabs.sendMessage", ...args]);
        throw new Error("Could not establish connection. Receiving end does not exist.");
      },
      query: async (info: any) => {
        calls.push(["tabs.query", info]);
        return options.tabs ?? [];
      },
    },
    scripting: {
      executeScript: async (details: any) => {
        calls.push(["executeScript", details]);
        if (details.target.tabId === options.failScriptTab) {
          throw new Error("Cannot access contents of the page.");
        }
        return [];
      },
    },
    alarms: {
      onAlarm: { addListener: (fn: any) => listeners.alarm.push(fn) },
      get: async (name: string) => alarms.get(name),
      create: async (name: string, info: any) => void alarms.set(name, { name, ...info }),
      clear: async (name: string) => alarms.delete(name),
    },
    action: {
      setBadgeText: async (details: any) => void calls.push(["setBadgeText", details.tabId, details.text]),
      setBadgeBackgroundColor: async () => {},
    },
  };
  const ports: any[] = [];
  return { calls, listeners, session, natives, alarms, ports };
}

let instance = 0;

/** A new worker with a new fake `chrome`. */
async function startWorker(options?: { failSessionSet?: boolean; tabs?: { id?: number }[]; failScriptTab?: number }) {
  const fake = installChrome(options);
  await import(`${MAIN}?worker=${++instance}`);
  const content = (documentId: string, frameId = 0, documentLifecycle = "active") => ({
    id: OWN,
    tab: { id: TAB },
    frameId,
    documentId,
    documentLifecycle,
    origin: "https://a.example",
    url: "https://a.example/login",
  });
  /** A runtime message (the popup's way): the answer, `undefined` for none. */
  const send = (message: any, sender: any) =>
    new Promise((resolve) => {
      if (fake.listeners.message[0](message, sender, resolve) !== true) {
        resolve(undefined);
      }
    });
  /** A new port of `sender` with the name `name`, as `chrome.runtime.connect` makes it. */
  const connect = (sender: any, name = "p2pass-content") => {
    const port = contentPort(name, sender);
    fake.ports.push(port);
    for (const fn of fake.listeners.connect) {
      fn(port);
    }
    return port;
  };
  /** A content script's message, as `content/main.ts` sends it: on a new port. */
  const post = (message: any, sender: any) => {
    const port = connect(sender);
    port.receive(message);
    return port;
  };
  const popup = { id: OWN, url: `chrome-extension://${OWN}/popup.html` };
  return { ...fake, content, send, connect, post, popup };
}

/** The background's side of a content script's port. As in Chrome, `disconnect()` fires no
 * `onDisconnect` on this side. */
function contentPort(name: string, sender: any) {
  const port: any = {
    name,
    sender,
    disconnected: false,
    posted: [] as any[],
    messageFns: [] as any[],
    onMessage: { addListener: (fn: any) => port.messageFns.push(fn) },
    onDisconnect: { addListener: () => {} },
    postMessage: (message: any) => port.posted.push(message),
    disconnect: () => {
      port.disconnected = true;
    },
    receive: (message: any) => {
      for (const fn of port.messageFns) {
        fn(structuredClone(message), port);
      }
    },
  };
  return port;
}

/** Waits until `check` is true (at most 2 s). */
async function until(check: () => boolean) {
  for (let i = 0; i < 400 && !check(); i++) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  assert.ok(check(), "the condition did not come");
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 30));
const stored = (session: Record<string, unknown>) => JSON.stringify(session);

test("a close of the port by the background itself drops the pending saves", async () => {
  const worker = await startWorker();
  const password = "pw-local-close";
  worker.post({ type: "Captured", username: "alice", password, current_password: null }, worker.content("D0"));
  await until(() => stored(worker.session).includes(password));
  // The popup opens the port; the desktop answers with a frame that does not parse: the
  // background closes the port itself (Chrome fires no onDisconnect then).
  const state = worker.send({ type: "PopupState", tab: TAB }, worker.popup);
  await until(() => worker.natives[0]?.sent.length > 0);
  worker.natives[0].receive({ type: "NotAMessage" });
  await state;
  assert.equal(worker.natives[0].disconnected, true);
  await until(() => !stored(worker.session).includes(password));
});

test("a Captured value over 4096 UTF-8 bytes is refused, and one of 4096 bytes is kept", async () => {
  const worker = await startWorker();
  const long = "a".repeat(4097);
  // 2049 characters, 4098 bytes: the limit counts bytes.
  const wide = "é".repeat(2049);
  const values = [
    { username: long, password: "pw-a", current_password: null },
    { username: "alice", password: wide, current_password: null },
    { username: "alice", password: "pw-b", current_password: long },
  ];
  for (const value of values) {
    worker.post({ type: "Captured", ...value }, worker.content("D0"));
  }
  await settle();
  for (const text of [long, wide, "pw-a", "pw-b"]) {
    assert.ok(!stored(worker.session).includes(text), "refused");
  }
  const edge = "é".repeat(2048);
  worker.post({ type: "Captured", username: "alice", password: edge, current_password: null }, worker.content("D0"));
  await until(() => stored(worker.session).includes(edge));
  worker.listeners.removed[0](TAB);
  await until(() => !stored(worker.session).includes(edge));
});

test("a new top document makes every frame of the tab report again", async () => {
  const worker = await startWorker();
  const asked = () =>
    worker.calls.filter((call) => call[0] === "tabs.sendMessage" && call[2]?.type === "ReportPageState");
  worker.post({ type: "PageState", has_password_field: false }, worker.content("T1"));
  await until(() => asked().length === 1);
  // The same top document again, and an iframe: nobody is asked.
  worker.post({ type: "PageState", has_password_field: true }, worker.content("T1"));
  worker.post({ type: "PageState", has_password_field: true }, worker.content("F1", 3));
  await settle();
  assert.equal(asked().length, 1);
  // The top frame has a new document: every frame of the tab, no frame named.
  worker.post({ type: "PageState", has_password_field: false }, worker.content("T2"));
  await until(() => asked().length === 2);
  assert.deepEqual(asked()[1], ["tabs.sendMessage", TAB, { type: "ReportPageState" }]);
  // A late `pagehide` of the old top document: Chrome's sender says it is not active, so it is
  // not a new top document.
  worker.post({ type: "PageState", has_password_field: false }, worker.content("T1", 0, "pending_deletion"));
  await settle();
  assert.equal(asked().length, 2);
  worker.listeners.removed[0](TAB);
  await settle();
});

test("the expiry alarm is there only while there is a pending save", async () => {
  const worker = await startWorker();
  await settle();
  assert.deepEqual([...worker.alarms.keys()], [], "none at a start without a pending save");
  worker.post({ type: "PageState", has_password_field: false }, worker.content("T1"));
  await settle();
  assert.deepEqual([...worker.alarms.keys()], [], "the frames alone need no alarm");
  worker.post({ type: "Captured", username: "alice", password: "pw-alarm", current_password: null }, worker.content("T1"));
  await until(() => worker.alarms.has("pending-expiry"));
  worker.listeners.removed[0](TAB);
  await until(() => !worker.alarms.has("pending-expiry"));
  // An alarm that is left over is cleared at its next run.
  await chrome.alarms.create("pending-expiry", { periodInMinutes: 1 });
  worker.listeners.alarm[0]({ name: "pending-expiry" });
  await until(() => !worker.alarms.has("pending-expiry"));
});

test("a failed write of the pending saves removes the stored copy", async () => {
  const worker = await startWorker({ failSessionSet: true });
  worker.post({ type: "Captured", username: "alice", password: "pw-quota", current_password: null }, worker.content("D0"));
  await until(() => worker.calls.some((call) => call[0] === "session.remove" && call[1] === "pending"));
  worker.listeners.removed[0](TAB);
  await settle();
});

/** Moves `Date.now` forward by `ms` for `run` (the decision reads the stored times). */
async function later<T>(ms: number, run: () => Promise<T>): Promise<T> {
  const realNow = Date.now;
  Date.now = () => realNow() + ms;
  try {
    return await run();
  } finally {
    Date.now = realNow;
  }
}

/** A worker with the native port open and p2pass unlocked: a popup state call answered by the
 * test (the probe finds no frame). */
async function openWorker() {
  const worker = await startWorker();
  const state = worker.send({ type: "PopupState", tab: 99 }, worker.popup);
  await until(() => worker.natives[0]?.sent.some((m: any) => m.type === "Status"));
  const status = worker.natives[0].sent.find((m: any) => m.type === "Status");
  worker.natives[0].receive({ type: "Status", request_id: status.request_id, locked: false, vaults: [] });
  await state;
  return worker;
}

/** A capture on `TAB` whose form is gone at once: its decision comes 15 s later. */
async function captureAndLeave(worker: any, password: string) {
  worker.post({ type: "Captured", username: "alice", password, current_password: null }, worker.content("D0"));
  await until(() => stored(worker.session).includes(password));
  worker.post({ type: "PageState", has_password_field: false }, worker.content("D0"));
  await until(() => stored(worker.session).includes('"Gone"'));
}

const badged = (worker: any) => worker.calls.filter((call: any) => call[0] === "setBadgeText" && call[2] === "1");

test("a decided pending whose check runs on the open port shows no badge before a Known answer (ruling R19)", async () => {
  const worker = await openWorker();
  await captureAndLeave(worker, "pw-known");
  await later(16_000, async () => {
    // A use of the pending saves (a page report) runs the decision; the check goes out at once.
    worker.post({ type: "PageState", has_password_field: false }, worker.content("D0"));
    await until(() => worker.natives[0].sent.some((m: any) => m.type === "CheckLogin"));
    await settle();
    assert.deepEqual(badged(worker), [], "no badge while the check runs");
    const check = worker.natives[0].sent.find((m: any) => m.type === "CheckLogin");
    worker.natives[0].receive({ type: "LoginCheck", request_id: check.request_id, status: "Known", items: [] });
    await until(() => !stored(worker.session).includes("pw-known"));
    await settle();
  });
  assert.deepEqual(badged(worker), [], "no badge for a Known login");
  worker.listeners.removed[0](TAB);
  await settle();
});

test("a decided pending shows the badge after a New answer, and at once when its check cannot run", async () => {
  const open = await openWorker();
  await captureAndLeave(open, "pw-new");
  await later(16_000, async () => {
    open.post({ type: "PageState", has_password_field: false }, open.content("D0"));
    await until(() => open.natives[0].sent.some((m: any) => m.type === "CheckLogin"));
    const check = open.natives[0].sent.find((m: any) => m.type === "CheckLogin");
    open.natives[0].receive({ type: "LoginCheck", request_id: check.request_id, status: "New", items: [] });
    await until(() => badged(open).length > 0);
  });
  assert.equal(badged(open)[0][1], TAB);
  open.listeners.removed[0](TAB);
  await settle();
  // No port: the check waits for the popup, and the badge shows at the decision.
  const closed = await startWorker();
  await captureAndLeave(closed, "pw-wait");
  await later(16_000, async () => {
    closed.post({ type: "PageState", has_password_field: false }, closed.content("D0"));
    await until(() => badged(closed).length > 0);
  });
  assert.equal(closed.natives.length, 0, "the decision does not open the port");
  closed.listeners.removed[0](TAB);
  await settle();
});

/** Runs `run` and gives the `console.warn` lines it wrote. */
async function warnings(run: () => Promise<void>): Promise<string[]> {
  const lines: string[] = [];
  const real = console.warn;
  console.warn = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
  try {
    await run();
  } finally {
    console.warn = real;
  }
  return lines;
}

test("a content script's runtime message is refused: a content message comes only on its port", async () => {
  const worker = await startWorker();
  const password = "pw-runtime-message";
  const lines = await warnings(async () => {
    const answer = await worker.send({ type: "Captured", username: "alice", password, current_password: null }, worker.content("D0"));
    assert.equal(answer, undefined, "no answer");
    worker.send({ type: "PageState", has_password_field: false }, worker.content("D0"));
    worker.send({ type: "RegisterFrame" }, worker.content("D0"));
    await settle();
  });
  assert.ok(!stored(worker.session).includes(password), "not stored");
  assert.equal(stored(worker.session).includes('"frames":{"7"'), false, "no page state taken");
  assert.equal(lines.length, 3, "each refusal has a line");
  assert.ok(lines.every((line) => !line.includes(password) && !line.includes("alice")), "no content in the log");
  // The same message on the port is taken.
  worker.post({ type: "Captured", username: "alice", password, current_password: null }, worker.content("D0"));
  await until(() => stored(worker.session).includes(password));
  worker.listeners.removed[0](TAB);
  await until(() => !stored(worker.session).includes(password));
});

test("the background closes a content port after its first message, and ignores a second one", async () => {
  const worker = await startWorker();
  const port = worker.post({ type: "Captured", username: "alice", password: "pw-first", current_password: null }, worker.content("D0"));
  await until(() => stored(worker.session).includes("pw-first"));
  await until(() => port.disconnected);
  port.receive({ type: "Captured", username: "alice", password: "pw-second", current_password: null });
  await settle();
  assert.ok(!stored(worker.session).includes("pw-second"), "a second message on a port is not taken");
  assert.deepEqual(port.posted, [], "no answer on the port");
  worker.listeners.removed[0](TAB);
  await until(() => !stored(worker.session).includes("pw-first"));
});

test("a port of the popup, of another name or of an unknown sender is closed at once", async () => {
  const worker = await startWorker();
  const password = "pw-refused-port";
  const captured = { type: "Captured", username: "alice", password, current_password: null };
  const other = { ...worker.content("D0"), id: "abcdefghijklmnopabcdefghijklmnop" };
  const lines = await warnings(async () => {
    for (const [sender, name] of [
      [worker.popup, "p2pass-content"],
      [worker.content("D0"), "p2pass-other"],
      [other, "p2pass-content"],
      [undefined, "p2pass-content"],
    ] as const) {
      const port = worker.connect(sender, name);
      assert.equal(port.disconnected, true, `closed: ${name}`);
      port.receive(captured);
    }
    await settle();
  });
  assert.ok(!stored(worker.session).includes(password), "nothing taken");
  assert.equal(lines.length, 4);
  assert.ok(lines.every((line) => !line.includes(password)), "no content in the log");
  // A message of a type that a content script may not send: refused on the port too.
  const refused = await warnings(async () => {
    worker.post({ type: "PopupState", tab: TAB }, worker.content("D0"));
    await settle();
  });
  assert.deepEqual(refused, ["p2pass: refused a message from the content"]);
  assert.equal(worker.natives.length, 0, "the port to the host did not open");
});

test("the frame of a content message comes from the port's sender, not from the message", async () => {
  const worker = await startWorker();
  worker.post(
    {
      type: "Captured",
      username: "alice",
      password: "pw-sender",
      current_password: null,
      origin: "https://evil.example",
      tab: 99,
      frameId: 5,
      documentId: "EVIL",
    },
    worker.content("D0"),
  );
  await until(() => stored(worker.session).includes("pw-sender"));
  const state = stored(worker.session);
  assert.ok(state.includes("https://a.example") && state.includes('"D0"'), "the sender's frame");
  assert.ok(!state.includes("evil") && !state.includes("EVIL") && !state.includes('"99"'), "not the body's");
  worker.listeners.removed[0](TAB);
  await until(() => !stored(worker.session).includes("pw-sender"));
});

test("an install or a reload puts the content script into every frame of the open http and https tabs", async () => {
  for (const reason of ["install", "update"]) {
    // Tab 4 refuses the script (an error page): the other tabs still get it, and nothing throws.
    const worker = await startWorker({ tabs: [{ id: 3 }, { id: 4 }, {}, { id: 5 }], failScriptTab: 4 });
    worker.listeners.installed[0]({ reason });
    await settle();
    assert.deepEqual(
      worker.calls.filter((call) => call[0] === "tabs.query"),
      [["tabs.query", { url: ["http://*/*", "https://*/*"] }]],
      reason,
    );
    assert.deepEqual(
      worker.calls.filter((call) => call[0] === "executeScript").map((call) => call[1]),
      [3, 4, 5].map((tabId) => ({ target: { tabId, allFrames: true }, files: ["content.js"] })),
      reason,
    );
  }
});

test("a Chrome update or a shared module update puts no content script into the tabs", async () => {
  for (const reason of ["chrome_update", "shared_module_update"]) {
    const worker = await startWorker({ tabs: [{ id: 3 }] });
    worker.listeners.installed[0]({ reason });
    await settle();
    assert.deepEqual(
      worker.calls.filter((call) => call[0] === "tabs.query" || call[0] === "executeScript"),
      [],
      reason,
    );
  }
});
