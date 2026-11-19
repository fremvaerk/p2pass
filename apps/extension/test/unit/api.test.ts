import assert from "node:assert/strict";
import { test } from "node:test";

import { PopupApi } from "../../src/background/api.ts";
import { HostPort } from "../../src/background/port.ts";
import { FrameRegistry } from "../../src/background/registry.ts";
import { toHex } from "../../src/shared/hex.ts";
import { fakeConnect, installStorage, settle } from "./fakes.ts";

const ownId = "ipogbahaohkgnnafjleojnlmaedbnlbe";
const token = "ab".repeat(32);
const newToken = "cd".repeat(32);
const client = "33".repeat(16);
const work = "1a".repeat(32);
const home = "1b".repeat(32);
const entryA = "21".repeat(16);
const entryH = "22".repeat(16);
const entryX = "23".repeat(16);
const password = "s3cret Pa55 é";
const TAB = 7;
const OTHER_TAB = 8;

function item(vault: string, vaultName: string, entry: string, title: string, username: string) {
  return { vault_id: vault, vault_name: vaultName, entry_id: entry, title, username };
}

const itemA = item(work, "Work", entryA, "A site", "alice");
const itemH = item(home, "Home", entryH, "H site", "bob");
const itemX = item(work, "Work", entryX, "Other site", "xavier");

/** The accounts of each origin, as the desktop's match rule gives them. */
const MATCHES: Record<string, unknown[]> = {
  "https://a.example": [{ ...itemA, secure: true }],
  "http://h.example": [{ ...itemH, secure: false }],
};

/** A fake desktop: the frames it answers to each request; `undefined` for no answer, "drop" for a
 * close. */
type Reply = (message: any) => any[] | "drop" | undefined;

function desktop(changes: Record<string, Reply> = {}): Reply {
  const handlers: Record<string, Reply> = {
    Status: (m) => [{ type: "Status", request_id: m.request_id, locked: false, vaults: [{ vault_id: work, name: "Work" }] }],
    ListMatching: (m) => [{ type: "Matches", request_id: m.request_id, items: MATCHES[m.origin] ?? [] }],
    GetCredential: (m) => [{ type: "Credential", request_id: m.request_id, username: "alice", password: toHex(password) }],
    PopupSearch: (m) => [{ type: "SearchResults", request_id: m.request_id, items: [itemX, itemA], truncated: true }],
    OpenEntry: (m) => [{ type: "Done", request_id: m.request_id }],
    ShowApp: (m) => [{ type: "Done", request_id: m.request_id }],
    Pair: () => undefined,
    ...changes,
  };
  return (m) => handlers[m.type]?.(m);
}

function frame(frameId: number, documentId: string, origin: string, tabId = TAB): any {
  return { id: ownId, tab: { id: tabId }, frameId, documentId, origin, url: `${origin}/login` };
}

/** The frames of the target tab: an http iframe registers first, then the top frame, then a
 * second frame of the top frame's origin. */
const FRAMES = [
  frame(2, "D2", "http://h.example"),
  frame(0, "D0", "https://a.example"),
  frame(5, "D5", "https://a.example"),
];

function setup(
  options: {
    token?: string | null;
    reply?: Reply;
    frames?: any[];
    framesOf?: (tabId: number) => any[];
    probeFails?: boolean;
  } = {},
) {
  const storage = installStorage(options.token === null ? {} : { token: options.token ?? token, client_id: client });
  const reply = options.reply ?? desktop();
  const { ports, connect } = fakeConnect((port, message) => {
    const frames = reply(message);
    if (frames === undefined) {
      return;
    }
    setTimeout(() => {
      if (frames === "drop") {
        port.drop();
      } else {
        for (const one of frames) {
          port.receive(one);
        }
      }
    }, 0);
  });
  const port = new HostPort(connect);
  const registry: FrameRegistry = new FrameRegistry(async (tabId) => {
    if (options.probeFails) {
      throw new Error("Could not establish connection. Receiving end does not exist.");
    }
    for (const one of options.framesOf?.(tabId) ?? options.frames ?? FRAMES) {
      registry.register(one);
    }
  }, 5);
  const delivered: any[] = [];
  const counts = { notified: 0 };
  const api = new PopupApi({
    port,
    registry,
    deliver: async (tabId, message, opts) => {
      delivered.push({ tabId, message, opts });
    },
    notify: () => {
      counts.notified += 1;
    },
  });
  return { api, port, ports, storage, delivered, counts };
}

/** Every request that the background sent, over all ports. */
function sent(ports: any[]) {
  return ports.flatMap((port) => port.sent);
}

/** Every key and every text in `value`, at any depth. */
function scan(value: unknown, keys = new Set<string>(), texts = new Set<string>()) {
  if (typeof value === "string") {
    texts.add(value);
  } else if (Array.isArray(value)) {
    for (const element of value) {
      scan(element, keys, texts);
    }
  } else if (typeof value === "object" && value !== null) {
    for (const [key, element] of Object.entries(value)) {
      keys.add(key);
      scan(element, keys, texts);
    }
  }
  return { keys, texts };
}

test("pair_answer_after_popup_closed_stores_token", async () => {
  const { api, ports, storage, counts } = setup({ token: null });
  assert.deepEqual(await api.pair("Chrome"), { ok: true });
  const pair = ports[0].sent[0];
  assert.deepEqual(pair, { type: "Pair", kind: "Browser", label: "Chrome", request_id: pair.request_id });
  // The popup closed when p2pass showed its dialog: nobody waits on the api now. The desktop
  // answers later.
  await settle();
  ports[0].receive({ type: "Paired", request_id: pair.request_id, client_id: client, token: newToken });
  await settle();
  assert.equal(storage.items.token, newToken);
  assert.equal(storage.items.client_id, client);
  assert.ok(counts.notified > 0, "an open popup is asked to refresh");
  const state = await api.state(TAB);
  assert.notEqual(state.kind, "not-paired");
  assert.equal(state.kind, "ready");
  // The new token goes on a new connection: a connection keeps its first client.
  assert.equal(ports[0].disconnected, true);
  assert.deepEqual(ports[1].sent[0], { type: "Status", token: newToken, request_id: ports[1].sent[0].request_id });
});

test("state during the pairing wait is pairing, and the wait ends on Denied, Busy and a close", async () => {
  for (const end of ["Denied", "Busy", "drop"]) {
    const { api, ports, storage } = setup({ token: null });
    await api.pair("My Chrome");
    assert.equal((await api.state(TAB)).kind, "pairing", end);
    const id = ports[0].sent[0].request_id;
    if (end === "drop") {
      ports[0].drop();
    } else {
      ports[0].receive({ type: end, request_id: id });
    }
    await settle();
    // After a close, p2pass is not running (once).
    assert.equal((await api.state(TAB)).kind, end === "drop" ? "not-running" : "not-paired", end);
    assert.equal((await api.state(TAB)).kind, "not-paired", end);
    assert.equal(storage.items.token, undefined, end);
  }
});

test("a Pair whose port closes with no frame gives not-running once", async () => {
  const { api } = setup({ token: null, reply: desktop({ Pair: () => "drop" }) });
  await api.pair("Chrome");
  await settle();
  assert.equal((await api.state(TAB)).kind, "not-running");
  // At the next popup open: the pairing state again.
  assert.equal((await api.state(TAB)).kind, "not-paired");
});

test("a Pair while p2pass is locked gives the locked state", async () => {
  const { api, ports } = setup({ token: null, reply: desktop({ Pair: (m) => [{ type: "Locked", request_id: m.request_id }] }) });
  await api.pair("Chrome");
  await settle();
  assert.equal((await api.state(TAB)).kind, "locked");
  // Unlock p2pass: ShowApp without a token.
  assert.deepEqual(await api.showApp(), { ok: true });
  const show = sent(ports).at(-1);
  assert.deepEqual(show, { type: "ShowApp", request_id: show.request_id });
  ports[0].receive({ type: "Unlocked" });
  assert.equal((await api.state(TAB)).kind, "not-paired");
});

test("pair refuses a label that the desktop would refuse, and a second Pair while one waits", async () => {
  const { api, ports } = setup({ token: null });
  assert.deepEqual(await api.pair(""), { ok: false });
  assert.deepEqual(await api.pair("é".repeat(33)), { ok: false }, "66 bytes");
  assert.deepEqual(await api.pair("a\ud800b"), { ok: false }, "a lone surrogate");
  assert.equal(sent(ports).length, 0);
  assert.deepEqual(await api.pair("é".repeat(32)), { ok: true }, "64 bytes");
  assert.deepEqual(await api.pair("Chrome"), { ok: true });
  assert.equal(sent(ports).filter((m) => m.type === "Pair").length, 1);
});

test("pair does nothing when the browser has a token", async () => {
  const { api, ports } = setup();
  assert.deepEqual(await api.pair("Chrome"), { ok: false });
  assert.equal(sent(ports).length, 0);
});

test("state without a token is not-paired and opens no port", async () => {
  const { api, ports } = setup({ token: null });
  assert.deepEqual(await api.state(TAB), { kind: "not-paired", sites: [] });
  assert.equal(ports.length, 0);
});

test("state for a locked p2pass is locked", async () => {
  const reply = desktop({ Status: (m) => [{ type: "Status", request_id: m.request_id, locked: true, vaults: [] }] });
  const { api } = setup({ reply });
  assert.deepEqual(await api.state(TAB), { kind: "locked", sites: [] });
});

test("state with no vault is no-vaults", async () => {
  const reply = desktop({ Status: (m) => [{ type: "Status", request_id: m.request_id, locked: false, vaults: [] }] });
  const { api, ports } = setup({ reply });
  assert.deepEqual(await api.state(TAB), { kind: "no-vaults", sites: [] });
  assert.equal(sent(ports).filter((m) => m.type === "ListMatching").length, 0);
});

test("state when the port closes with no frame is not-running", async () => {
  const { api, ports, storage } = setup({ reply: desktop({ Status: () => "drop" }) });
  assert.deepEqual(await api.state(TAB), { kind: "not-running", sites: [] });
  assert.equal(ports.length, 1, "no second start of the host");
  assert.equal(storage.items.token, token);
});

test("a NotFound to Status keeps the token and is not not-paired", async () => {
  const { api, ports, storage } = setup({ reply: desktop({ Status: (m) => [{ type: "NotFound", request_id: m.request_id }] }) });
  const state = await api.state(TAB);
  assert.notEqual(state.kind, "not-paired");
  assert.equal(state.kind, "not-running");
  assert.equal(storage.items.token, token);
  assert.equal(sent(ports).filter((m) => m.type === "Status").length, 2, "one more try");
});

test("a Status answer that was made stale by a push is asked again", async () => {
  let first = true;
  const reply = desktop({
    Status: (m) => {
      const answer = { type: "Status", request_id: m.request_id, locked: !first, vaults: [] };
      const frames = first ? [{ type: "Locked" }, answer] : [answer];
      first = false;
      return frames;
    },
  });
  const { api } = setup({ reply });
  assert.equal((await api.state(TAB)).kind, "locked");
});

test("a probe whose sendMessage rejects gives no site and kind ready", async () => {
  const { api, ports } = setup({ probeFails: true });
  assert.deepEqual(await api.state(TAB), { kind: "ready", sites: [] });
  assert.equal(sent(ports).filter((m) => m.type === "ListMatching").length, 0);
});

test("state lists the accounts of each origin, the top frame first", async () => {
  const { api, ports } = setup();
  const state = await api.state(TAB);
  assert.equal(state.kind, "ready");
  const lists = sent(ports).filter((m) => m.type === "ListMatching");
  assert.deepEqual(
    lists.map((m) => [m.origin, m.token]),
    [
      ["https://a.example", token],
      ["http://h.example", token],
    ],
  );
  assert.equal(state.sites.length, 2);
  const [a, h] = state.sites;
  assert.equal(a.origin, "https://a.example");
  assert.equal(a.secure, true);
  assert.equal(h.origin, "http://h.example");
  assert.equal(h.secure, false);
  assert.notEqual(a.frame, h.frame);
  assert.equal(typeof a.frame, "string");
  assert.deepEqual(a.accounts, [{ ref: a.accounts[0].ref, title: "A site", username: "alice", vaultName: "Work" }]);
  assert.deepEqual(h.accounts, [{ ref: h.accounts[0].ref, title: "H site", username: "bob", vaultName: "Home" }]);
  assert.equal(typeof a.accounts[0].ref, "string");
  assert.notEqual(a.accounts[0].ref, h.accounts[0].ref);
  // The ref is opaque: no id of the entry or the vault.
  assert.ok(!a.accounts[0].ref.includes(entryA) && !a.accounts[0].ref.includes(work));
});

test("fill sends GetCredential with the snapshot origin and delivers to that frame and document", async () => {
  const { api, ports, delivered } = setup();
  const state = await api.state(TAB);
  const [a, h] = state.sites;
  assert.deepEqual(await api.fill(a.accounts[0].ref), { ok: true });
  const get = sent(ports).filter((m) => m.type === "GetCredential");
  assert.deepEqual(get, [
    { type: "GetCredential", token, vault_id: work, entry_id: entryA, origin: "https://a.example", request_id: get[0].request_id },
  ]);
  assert.deepEqual(delivered, [
    { tabId: TAB, message: { type: "Fill", username: "alice", password }, opts: { frameId: 0, documentId: "D0" } },
  ]);
  await api.fill(h.accounts[0].ref);
  assert.equal(sent(ports).filter((m) => m.type === "GetCredential")[1].origin, "http://h.example");
  assert.deepEqual(delivered[1].opts, { frameId: 2, documentId: "D2" });
});

test("a fill whose delivery has no receiver is dropped silently", async () => {
  const storage = installStorage({ token, client_id: client });
  const { ports, connect } = fakeConnect((port, message) => {
    setTimeout(() => {
      for (const one of desktop()(message) as any[]) {
        port.receive(one);
      }
    }, 0);
  });
  const registry: FrameRegistry = new FrameRegistry(async () => {
    registry.register(frame(0, "D0", "https://a.example"));
  }, 5);
  const api = new PopupApi({
    port: new HostPort(connect),
    registry,
    deliver: () => Promise.reject(new Error("Could not establish connection. Receiving end does not exist.")),
    notify: () => {},
  });
  const state = await api.state(TAB);
  assert.deepEqual(await api.fill(state.sites[0].accounts[0].ref), { ok: true });
  await settle();
  assert.equal(storage.items.token, token);
  assert.equal(sent(ports).filter((m) => m.type === "GetCredential").length, 1);
});

test("a Credential that arrives after a Locked push is never delivered", async () => {
  const reply = desktop({
    GetCredential: (m) => [
      { type: "Locked" },
      { type: "Credential", request_id: m.request_id, username: "alice", password: toHex(password) },
    ],
  });
  const { api, delivered } = setup({ reply });
  const state = await api.state(TAB);
  assert.deepEqual(await api.fill(state.sites[0].accounts[0].ref), { ok: false });
  await settle();
  assert.deepEqual(delivered, []);
});

test("fill and openEntry with a ref that the background did not give send nothing", async () => {
  const { api, ports } = setup();
  await api.state(TAB);
  const before = sent(ports).length;
  assert.deepEqual(await api.fill("not-a-ref"), { ok: false });
  assert.deepEqual(await api.openEntry("not-a-ref"), { ok: false });
  assert.equal(sent(ports).length, before);
});

test("search marks the results of the tab's sites as fillable", async () => {
  const { api, ports, delivered } = setup();
  const state = await api.state(TAB);
  const search = await api.search("site");
  assert.deepEqual(sent(ports).filter((m) => m.type === "PopupSearch").map((m) => [m.query, m.token]), [["site", token]]);
  assert.equal(search.truncated, true);
  const [x, a] = search.results;
  assert.deepEqual(x, { ref: x.ref, title: "Other site", username: "xavier", vaultName: "Work", fillable: false });
  assert.deepEqual(a, { ref: a.ref, title: "A site", username: "alice", vaultName: "Work", fillable: true, secure: true });
  assert.equal(a.ref, state.sites[0].accounts[0].ref);
  // Open in p2pass for the result of another site.
  assert.deepEqual(await api.openEntry(x.ref), { ok: true });
  const open = sent(ports).filter((m) => m.type === "OpenEntry");
  assert.deepEqual(open, [{ type: "OpenEntry", token, vault_id: work, entry_id: entryX, request_id: open[0].request_id }]);
  // A result of another site has no frame: no fill.
  assert.deepEqual(await api.fill(x.ref), { ok: false });
  assert.deepEqual(delivered, []);
});

test("the popup-facing results never contain a password", async () => {
  const { api } = setup();
  const results: unknown[] = [];
  results.push(await api.state(TAB));
  const state = results[0] as any;
  results.push(await api.fill(state.sites[0].accounts[0].ref));
  results.push(await api.search("site"));
  results.push(await api.openEntry(state.sites[0].accounts[0].ref));
  results.push(await api.showApp());
  const { keys, texts } = scan(results);
  assert.ok(!keys.has("password"), [...keys].join(","));
  assert.ok(!texts.has(password) && !texts.has(toHex(password)));
  for (const text of texts) {
    assert.ok(!text.includes(token), "no token");
  }
  const paired = setup({ token: null });
  const pair = await paired.api.pair("Chrome");
  assert.ok(!scan(pair).keys.has("password"));
});

test("an Unpaired answer clears the token", async () => {
  const { api, storage } = setup({ reply: desktop({ Status: (m) => [{ type: "Unpaired", request_id: m.request_id }] }) });
  assert.deepEqual(await api.state(TAB), { kind: "not-paired", sites: [] });
  assert.equal(storage.items.token, undefined);
  assert.equal(storage.items.client_id, undefined);
});

test("an Unpaired answer to an action clears the token and asks the popup to refresh", async () => {
  const { api, storage, counts } = setup({ reply: desktop({ PopupSearch: (m) => [{ type: "Unpaired", request_id: m.request_id }] }) });
  await api.state(TAB);
  const notified = counts.notified;
  assert.deepEqual(await api.search("x"), { results: [], truncated: false });
  assert.equal(storage.items.token, undefined);
  assert.ok(counts.notified > notified);
});

test("an Unpaired push clears the token and asks the popup to refresh", async () => {
  const { api, ports, storage, counts } = setup();
  await api.state(TAB);
  ports[0].receive({ type: "Unpaired" });
  await settle();
  assert.equal(storage.items.token, undefined);
  assert.ok(counts.notified > 0);
  assert.equal((await api.state(TAB)).kind, "not-paired");
});

test("Locked, Unlocked and AclChanged pushes ask the popup to refresh, and Locked drops the refs", async () => {
  const { api, ports, counts, delivered } = setup();
  const state = await api.state(TAB);
  for (const type of ["Unlocked", "AclChanged", "Locked"]) {
    const before = counts.notified;
    ports[0].receive({ type });
    await settle();
    assert.equal(counts.notified, before + 1, type);
  }
  assert.deepEqual(await api.fill(state.sites[0].accounts[0].ref), { ok: false });
  assert.deepEqual(delivered, []);
});

test("showApp sends the token when the browser has one", async () => {
  const { api, ports } = setup();
  assert.deepEqual(await api.showApp(), { ok: true });
  const show = sent(ports)[0];
  assert.deepEqual(show, { type: "ShowApp", token, request_id: show.request_id });
});

test("initTokenStorage runs before any token read", async () => {
  const { api, storage } = setup();
  await api.state(TAB);
  const first = storage.log.findIndex((call) => call[0] === "get");
  assert.deepEqual(storage.log[0], ["setAccessLevel", { accessLevel: "TRUSTED_CONTEXTS" }]);
  assert.ok(first > storage.log.findIndex((call) => call[0] === "setAccessLevel done"));
  assert.equal(storage.log.filter((call) => call[0] === "setAccessLevel").length, 1);
});

test("no token is read or written when setAccessLevel fails", async () => {
  const storage = installStorage({ token, client_id: client });
  const local = (globalThis as any).chrome.storage.local;
  local.setAccessLevel = async () => {
    throw new Error("This StorageArea is not available for setting access level");
  };
  const { getToken, setToken, clearToken } = await import("../../src/background/token.ts");
  await assert.rejects(getToken());
  await assert.rejects(setToken(newToken, client));
  await assert.rejects(clearToken());
  assert.deepEqual(storage.log, []);
  assert.equal(storage.items.token, token);
});

/** The standard desktop, but it holds the first `ListMatching` for `origin`: the test answers it
 * later with `release`. */
function holding(origin: string) {
  const base = desktop();
  let held: any = null;
  const reply: Reply = (m) => {
    if (held === null && m.type === "ListMatching" && m.origin === origin) {
      held = m;
      return undefined;
    }
    return base(m);
  };
  const release = (port: any) => {
    assert.ok(held !== null, "the ListMatching was sent");
    port.receive({ type: "Matches", request_id: held.request_id, items: MATCHES[origin] });
  };
  return { reply, release, isHeld: () => held !== null };
}

test("a late answer of an older state call adds no usable ref", async () => {
  const hold = holding("https://a.example");
  const { api, ports, delivered } = setup({
    reply: hold.reply,
    framesOf: (tabId) =>
      tabId === TAB
        ? [frame(0, "D0", "https://a.example")]
        : [frame(0, "E0", "https://b.example", OTHER_TAB)],
  });
  const a = api.state(TAB);
  await settle();
  assert.ok(hold.isHeld());
  const b = await api.state(OTHER_TAB);
  assert.equal(b.kind, "ready");
  // Tab A's ListMatching answer arrives after tab B's state completed.
  hold.release(ports[0]);
  const late = await a;
  const lateRef = late.sites[0].accounts[0].ref;
  const before = sent(ports).length;
  assert.deepEqual(await api.fill(lateRef), { ok: false });
  assert.deepEqual(await api.openEntry(lateRef), { ok: false });
  assert.equal(sent(ports).length, before, "nothing sent");
  // A search from tab B's popup: tab A's account is not fillable there.
  const search = await api.search("site");
  const resultA = search.results.find((result: any) => result.title === "A site");
  assert.equal(resultA.fillable, false);
  assert.equal(resultA.secure, undefined);
  await api.fill(resultA.ref);
  assert.equal(sent(ports).filter((m) => m.type === "GetCredential").length, 0);
  assert.deepEqual(delivered, []);
});

test("a Refresh during a state call gives both calls the newer view", async () => {
  const hold = holding("https://a.example");
  const { api, ports, counts, delivered } = setup({ reply: hold.reply });
  const first = api.state(TAB);
  await settle();
  assert.ok(hold.isHeld());
  // p2pass unlocks: the open popup is asked to refresh, and it asks for the state again.
  const notified = counts.notified;
  ports[0].receive({ type: "Unlocked" });
  await settle(1);
  assert.equal(counts.notified, notified + 1);
  const second = api.state(TAB);
  // The older call's answer arrives late.
  hold.release(ports[0]);
  const [one, two] = await Promise.all([first, second]);
  assert.equal(two.kind, "ready");
  assert.equal(two.sites.length, 2, "the newer call found the frames");
  assert.deepEqual(one, two);
  assert.deepEqual(await api.fill(two.sites[0].accounts[0].ref), { ok: true });
  assert.deepEqual(delivered[0].opts, { frameId: 0, documentId: "D0" });
});

test("two state calls of one tab at once: the newer has the frames, and both give its view", async () => {
  const { api, delivered } = setup();
  const [one, two] = await Promise.all([api.state(TAB), api.state(TAB)]);
  assert.equal(two.sites.length, 2);
  assert.equal(two.sites[0].accounts.length, 1);
  assert.deepEqual(one, two);
  assert.deepEqual(await api.fill(two.sites[0].accounts[0].ref), { ok: true });
  assert.equal(delivered.length, 1);
});

test("the refs of a state call that an AclChanged push overtook are not usable", async () => {
  const hold = holding("http://h.example");
  const { api, ports } = setup({ reply: hold.reply });
  const call = api.state(TAB);
  await settle();
  assert.ok(hold.isHeld(), "the a.example accounts are in, h.example waits");
  ports[0].receive({ type: "AclChanged" });
  hold.release(ports[0]);
  const view = await call;
  const before = sent(ports).length;
  assert.deepEqual(await api.fill(view.sites[0].accounts[0].ref), { ok: false });
  assert.equal(sent(ports).length, before);
});

test("a search answer that arrives after a new state call started gives no result", async () => {
  const base = desktop();
  let held: any = null;
  const reply: Reply = (m) => {
    if (m.type === "PopupSearch") {
      held = m;
      return undefined;
    }
    return base(m);
  };
  const { api, ports } = setup({ reply });
  await api.state(TAB);
  const search = api.search("site");
  await settle(1);
  assert.ok(held !== null);
  const next = api.state(TAB);
  ports[0].receive({ type: "SearchResults", request_id: held.request_id, items: [itemA], truncated: false });
  assert.deepEqual(await search, { results: [], truncated: false });
  await next;
});
