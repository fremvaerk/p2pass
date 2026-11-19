// The background's answers to the popup (design 2026-11-19 §6.1, §7.1–§7.3, §7.5). The popup
// gets accounts, search results and states, never a password, a token or an id of p2pass: it
// names an account by a `ref` of this module. A fill goes only to the frame and document that the
// background registered for that account's site, with the origin of that frame.

import { fromHex } from "../shared/hex.ts";
import type {
  Account,
  Done,
  Fill,
  SearchResult,
  SearchView,
  Site,
  StateKind,
  StateView,
} from "../shared/internal.ts";
import type { Answer, EntryId, Item, VaultId } from "../shared/protocol.ts";
import { type HostPort, type Outgoing, PortError, type PortErrorReason } from "./port.ts";
import type { FrameRef, FrameRegistry } from "./registry.ts";
import { clearToken, getToken, setToken } from "./token.ts";

/** The longest label that the desktop takes, in UTF-8 bytes (design §4.3). */
const LABEL_LIMIT = 64;
const LONE_SURROGATE = /[\ud800-\udfff]/u;
const encoder = new TextEncoder();

export type ApiDeps = {
  port: HostPort;
  registry: FrameRegistry;
  /** `chrome.tabs.sendMessage` to one frame and document. */
  deliver: (
    tabId: number,
    message: Fill,
    options: { frameId: number; documentId: string },
  ) => Promise<unknown>;
  /** Asks an open popup to ask for the state again. */
  notify: () => void;
};

/** What a `ref` stands for: an entry, and for an account of a site, that site's frame. */
type Target = { vaultId: VaultId; entryId: EntryId; frame: FrameRef | null; secure: boolean };

/** The answer to a request, or why there is none. */
type Outcome = Answer | PortErrorReason;

function view(kind: StateKind, sites: Site[] = []): StateView {
  return { kind, sites };
}

function isLabel(label: string): boolean {
  const bytes = encoder.encode(label).length;
  return bytes > 0 && bytes <= LABEL_LIMIT && !LONE_SURROGATE.test(label);
}

/** The frames of each origin, the top frame's origin first, then in the order they registered.
 * A fill for an origin goes to its top frame, else to its first frame. */
function siteFrames(frames: FrameRef[]): FrameRef[] {
  const byOrigin = new Map<string, FrameRef>();
  for (const frame of [...frames.filter((f) => f.top), ...frames.filter((f) => !f.top)]) {
    if (!byOrigin.has(frame.origin)) {
      byOrigin.set(frame.origin, frame);
    }
  }
  return [...byOrigin.values()];
}

export class PopupApi {
  #port: HostPort;
  #registry: FrameRegistry;
  #deliver: ApiDeps["deliver"];
  #notify: () => void;
  /** Each state call takes the next number. A push that changes the access takes one too, so
   * every state call before it is older. */
  #seq = 0;
  /** The newest state call: its number, its tab and its answer. */
  #latest: { seq: number; tabId: number; answer: Promise<StateView> } | null = null;
  /** The refs that the popup may use: those of the newest state call once it completed (all for
   * its tab) and of the searches made with it. `null` while that call runs and after a push. */
  #view: { tabId: number; refs: Map<string, Target> } | null = null;
  #nextRef = 1;
  /** A `Pair` is sent and its answer has not come yet. */
  #pairing = false;
  /** The port closed before the answer to the last `Pair`: the next state is `not-running`. */
  #pairClosed = false;

  constructor(deps: ApiDeps) {
    this.#port = deps.port;
    this.#registry = deps.registry;
    this.#deliver = deps.deliver;
    this.#notify = deps.notify;
    this.#port.onPush((push) => {
      if (push.type !== "Unlocked") {
        // The refs, and those of a state call that runs now, are of the old access state.
        this.#seq += 1;
        this.#view = null;
      }
      void this.#afterPush(push.type === "Unpaired");
    });
  }

  /**
   * The state of the popup for the tab `tabId`. Only the refs of the newest call are usable: a
   * late answer of an older call adds none. An older call of the same tab (a `Refresh` while a
   * state runs) gives the newest call's answer, so the popup never shows accounts that do not
   * fill.
   */
  state(tabId: number): Promise<StateView> {
    const seq = ++this.#seq;
    this.#view = null;
    const refs = new Map<string, Target>();
    const answer = this.#load(tabId, refs).then((own) => this.#settle(seq, tabId, refs, own));
    this.#latest = { seq, tabId, answer };
    return answer;
  }

  #settle(
    seq: number,
    tabId: number,
    refs: Map<string, Target>,
    own: StateView,
  ): StateView | Promise<StateView> {
    if (seq === this.#seq) {
      this.#view = { tabId, refs };
      return own;
    }
    const latest = this.#latest;
    if (latest !== null && latest.seq > seq && latest.tabId === tabId) {
      return latest.answer;
    }
    // Overtaken by a push, or by a state call of another tab: its refs are never usable.
    return own;
  }

  /** The state of `tabId`; the refs of its accounts go into `refs`. */
  async #load(tabId: number, refs: Map<string, Target>): Promise<StateView> {
    if (this.#pairing) {
      return view("pairing");
    }
    const token = await getToken();
    if (token === null) {
      if (this.#pairClosed) {
        // Once: at the next popup open, the pairing state again (design §7.5).
        this.#pairClosed = false;
        return view("not-running");
      }
      // A Pair while p2pass is locked gets `Locked`: the popup offers to unlock (design §7.1).
      return view(this.#port.locked === true ? "locked" : "not-paired");
    }
    const probe = this.#registry.probe(tabId);
    const kind = await this.#status(token);
    if (kind !== "ready") {
      return view(kind);
    }
    const sites: Site[] = [];
    // One request at a time: a connection has at most 8 open requests (design §4.2).
    for (const frame of siteFrames(await probe)) {
      const answer = await this.#ask({ type: "ListMatching", token, origin: frame.origin });
      const failed = this.#failure(answer);
      if (failed !== null) {
        return view(failed);
      }
      const accounts =
        typeof answer !== "string" && answer.type === "Matches"
          ? answer.items.map((item) => this.#account(refs, item, frame))
          : [];
      sites.push({
        origin: frame.origin,
        frame: `f${this.#nextRef++}`,
        secure: frame.origin.startsWith("https:"),
        accounts,
      });
    }
    return view("ready", sites);
  }

  /** Fills the account of `ref` into the frame of its site. */
  async fill(ref: string): Promise<Done> {
    const token = await getToken();
    if (token === null) {
      return { ok: false };
    }
    // No await from this read to the send of GetCredential.
    const target = this.#view?.refs.get(ref);
    if (target === undefined || target.frame === null) {
      return { ok: false };
    }
    // The snapshot of the target, at the click (design §6.1).
    const { tabId, frameId, documentId, origin } = target.frame;
    const answer = await this.#ask({
      type: "GetCredential",
      token,
      vault_id: target.vaultId,
      entry_id: target.entryId,
      origin,
    });
    if (typeof answer === "string" || answer.type !== "Credential") {
      this.#refreshOnUnpaired(answer);
      return { ok: false };
    }
    const password = fromHex(answer.password);
    if (password === null) {
      return { ok: false };
    }
    // Only to that document: Chrome drops the message when the frame has a new document. No
    // fallback to the frame or the tab.
    const fill: Fill = { type: "Fill", username: answer.username, password };
    this.#deliver(tabId, fill, { frameId, documentId }).catch(() => {
      this.#registry.forgetDocument(documentId);
    });
    return { ok: true };
  }

  /** Searches the Logins of the browser's vaults. */
  async search(query: string): Promise<SearchView> {
    const none: SearchView = { results: [], truncated: false };
    const token = await getToken();
    const view = this.#view;
    if (token === null || view === null) {
      return none;
    }
    const answer = await this.#ask({ type: "PopupSearch", token, query });
    if (typeof answer === "string" || answer.type !== "SearchResults") {
      this.#refreshOnUnpaired(answer);
      return none;
    }
    if (this.#view !== view) {
      // A state call or a push came during the search: the popup asks again with the new state.
      return none;
    }
    const results = answer.items.map((item): SearchResult => {
      const vaultId = item.vault_id;
      const entryId = item.entry_id;
      for (const [ref, target] of view.refs) {
        if (target.frame !== null && target.vaultId === vaultId && target.entryId === entryId) {
          return { ...this.#shown(ref, item), fillable: true, secure: target.secure };
        }
      }
      const ref = this.#newRef(view.refs, { vaultId, entryId, frame: null, secure: false });
      return { ...this.#shown(ref, item), fillable: false };
    });
    return { results, truncated: answer.truncated };
  }

  /**
   * Sends `Pair` and returns at once: p2pass's dialog activates p2pass, and Chrome closes the
   * popup before the answer. The background waits for it itself (the open port keeps the worker
   * alive). `ok` is false for a label that the desktop would refuse and when the browser has a
   * token.
   */
  async pair(label: string): Promise<Done> {
    if (this.#pairing) {
      return { ok: true };
    }
    if (!isLabel(label) || (await getToken()) !== null) {
      return { ok: false };
    }
    if (this.#pairing) {
      return { ok: true };
    }
    this.#pairing = true;
    this.#pairClosed = false;
    void this.#waitForPairing(this.#port.request({ type: "Pair", kind: "Browser", label }));
    return { ok: true };
  }

  /** Shows the entry of `ref` in p2pass. */
  async openEntry(ref: string): Promise<Done> {
    const token = await getToken();
    if (token === null) {
      return { ok: false };
    }
    const target = this.#view?.refs.get(ref);
    if (target === undefined) {
      return { ok: false };
    }
    const answer = await this.#ask({
      type: "OpenEntry",
      token,
      vault_id: target.vaultId,
      entry_id: target.entryId,
    });
    this.#refreshOnUnpaired(answer);
    return { ok: typeof answer !== "string" && answer.type === "Done" };
  }

  /** Brings p2pass to the front; it works while locked and without a token (design §5). */
  async showApp(): Promise<Done> {
    const token = await getToken();
    const answer = await this.#ask(
      token === null ? { type: "ShowApp" } : { type: "ShowApp", token },
    );
    this.#refreshOnUnpaired(answer);
    return { ok: typeof answer !== "string" && answer.type === "Done" };
  }

  /** The kind of state from `Status`: one more try after an answer that says nothing about the
   * state (a stale answer, `NotFound` for a store error, `Busy`, a `ProtocolError`). */
  async #status(token: string): Promise<StateKind> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const answer = await this.#ask({ type: "Status", token });
      const failed = this.#failure(answer);
      if (failed !== null) {
        return failed;
      }
      if (typeof answer !== "string" && answer.type === "Status") {
        if (answer.locked) {
          return "locked";
        }
        return answer.vaults.length === 0 ? "no-vaults" : "ready";
      }
    }
    // p2pass gave no state: the popup asks to open it again (designer's room).
    return "not-running";
  }

  /** The state that an answer forces: not running after a close, locked, not paired. */
  #failure(answer: Outcome): StateKind | null {
    if (answer === "Disconnected") {
      return "not-running";
    }
    if (typeof answer !== "string" && answer.type === "Locked") {
      return "locked";
    }
    if (typeof answer !== "string" && answer.type === "Unpaired") {
      return "not-paired";
    }
    return null;
  }

  /** Sends `message`. An `Unpaired` answer deletes the token: only `Unpaired` means that the
   * token is gone (never `NotFound`). */
  async #ask(message: Outgoing): Promise<Outcome> {
    let answer: Answer;
    try {
      answer = await this.#port.request(message);
    } catch (error) {
      if (error instanceof PortError) {
        return error.reason;
      }
      throw error;
    }
    if (answer.type === "Unpaired") {
      await clearToken();
    }
    return answer;
  }

  #refreshOnUnpaired(answer: Outcome): void {
    if (typeof answer !== "string" && answer.type === "Unpaired") {
      this.#notify();
    }
  }

  async #waitForPairing(answer: Promise<Answer>): Promise<void> {
    try {
      const paired = await answer;
      if (paired.type === "Paired") {
        await setToken(paired.token, paired.client_id);
        // A connection keeps its first client: the new token goes on a new one.
        this.#port.close();
      }
      // `Denied`, `Busy`, `Locked` (then `locked` is true), `ProtocolError`: no token.
    } catch (error) {
      // The port closed (`Disconnected`), or the token was not stored.
      this.#pairClosed = error instanceof PortError;
    } finally {
      this.#pairing = false;
      this.#notify();
    }
  }

  async #afterPush(unpaired: boolean): Promise<void> {
    try {
      if (unpaired) {
        await clearToken();
      }
    } catch {
      // The next request gets `Unpaired` again.
    } finally {
      this.#notify();
    }
  }

  #newRef(refs: Map<string, Target>, target: Target): string {
    const ref = `a${this.#nextRef++}`;
    refs.set(ref, target);
    return ref;
  }

  #account(refs: Map<string, Target>, item: Item & { secure: boolean }, frame: FrameRef): Account {
    const ref = this.#newRef(refs, {
      vaultId: item.vault_id,
      entryId: item.entry_id,
      frame,
      secure: item.secure,
    });
    return this.#shown(ref, item);
  }

  #shown(ref: string, item: Item): Account {
    return { ref, title: item.title, username: item.username, vaultName: item.vault_name };
  }
}
