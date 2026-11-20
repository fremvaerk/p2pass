// The background's answers to the popup (design 2026-11-19 §6.1, §7.1–§7.5). The popup gets
// accounts, search results, states and pending saves, never a password, a token or an id of
// p2pass: it names an account by a `ref` and a pending save by an `id` of this module. A fill goes
// only to the frame and document that the background registered for that account's site, with the
// origin of that frame. A save or an update sends the password that the background stored at the
// capture.

import { fromHex, toHex } from "../shared/hex.ts";
import type {
  Account,
  Done,
  Fill,
  PendingView,
  SearchResult,
  SearchView,
  Site,
  StateKind,
  StateView,
} from "../shared/internal.ts";
import type {
  Answer,
  EntryId,
  Item,
  OriginItem,
  Token,
  VaultId,
  VaultRow,
} from "../shared/protocol.ts";
import {
  type CheckState,
  type Pending,
  type PendingState,
  applyCheck,
  shown,
  take,
  waitingChecks,
} from "./pending.ts";
import { type HostPort, type Outgoing, PortError, type PortErrorReason } from "./port.ts";
import type { FrameRef, FrameRegistry } from "./registry.ts";
import { clearToken, getToken, setToken } from "./token.ts";

/** The longest label that the desktop takes, in UTF-8 bytes (design §4.3). */
const LABEL_LIMIT = 64;
/** A vault id; a request with another value does not parse, and the desktop closes the
 * connection (design §5). */
const VAULT_ID = /^[0-9a-f]{64}$/;
/** The `chrome.storage.local` key of the last vault that a save used (not a secret). */
const LAST_VAULT = "lastVault";
const LONE_SURROGATE = /[\ud800-\udfff]/u;
const encoder = new TextEncoder();

/**
 * The pending saves (design §7.4), as `main.ts` keeps them. Each `update` first runs the decision
 * and the expiry at the current time (`advance`), then `change` with that time, stores the result
 * and gives it. The calls run one at a time.
 */
export type PendingAccess = {
  update(change?: (state: PendingState, now: number) => PendingState): Promise<PendingState>;
};

export type ApiDeps = {
  port: HostPort;
  registry: FrameRegistry;
  pending: PendingAccess;
  /** `chrome.tabs.sendMessage` to one frame and document. */
  deliver: (
    tabId: number,
    message: Fill,
    options: { frameId: number; documentId: string },
  ) => Promise<unknown>;
  /** Asks an open popup to ask for the state again. */
  notify: () => void;
  /** The set of `checking()` changed: the badges are set again. */
  checksChanged: () => void;
};

/** What a `ref` stands for: an entry with its stored username; for an account of a site, that
 * site's frame; for an account of a pending save (a candidate or an account of its site), that
 * pending save's id. */
type Target = {
  vaultId: VaultId;
  entryId: EntryId;
  frame: FrameRef | null;
  secure: boolean;
  username: string;
  pending: string | null;
};

/** The answer to a request, or why there is none. */
type Outcome = Answer | PortErrorReason;

function view(kind: StateKind, sites: Site[] = []): StateView {
  return { kind, sites };
}

/** The site name of a pending save: the host of its origin (the title that a save gives). */
function siteName(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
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
  #pending: PendingAccess;
  #deliver: ApiDeps["deliver"];
  #notify: () => void;
  #checksChanged: () => void;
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
  /** The last `Pair` got `Locked`: without a token, the state is `locked` while the port says
   * that p2pass is locked (design §7.1 step 2). Without it, a browser with no token shows the
   * pairing state, also when the port still says locked: after `Unpaired` (a removed client,
   * design §7.5), the lock state is that of a client that is gone. */
  #pairLocked = false;
  /** The check of each pending save that runs now, by the pending save's id. */
  #checks = new Map<string, Promise<boolean>>();
  /** The pending saves whose check `checkPending` starts (from its call, before `#checks` has
   * them), with the number of those calls. */
  #starting = new Map<string, number>();

  constructor(deps: ApiDeps) {
    this.#port = deps.port;
    this.#registry = deps.registry;
    this.#pending = deps.pending;
    this.#deliver = deps.deliver;
    this.#notify = deps.notify;
    this.#checksChanged = deps.checksChanged;
    this.#port.onPush((push) => {
      if (push.type !== "Unlocked") {
        // The refs, and those of a state call that runs now, are of the old access state.
        this.#seq += 1;
        this.#view = null;
      }
      void this.#afterPush(push.type === "Unpaired");
      if (push.type === "Unlocked") {
        // A check that waited for the unlock (design §7.4 step 3).
        this.checkPending().catch(() => {});
      }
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
    // The decisions and expiries that are due, in every state (design §7.4 step 2).
    await this.#pending.update();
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
      return view(this.#pairLocked && this.#port.locked === true ? "locked" : "not-paired");
    }
    const probe = this.#registry.probe(tabId);
    const status = await this.#status(token);
    if (status.kind === "locked") {
      // A pending save after its decision waits for the unlock (design §7.4 step 4).
      const pending = shown(await this.#pending.update(), tabId);
      return pending === undefined
        ? view("locked")
        : { ...view("locked"), pending: waitingView(pending) };
    }
    if (status.kind !== "ready") {
      return view(status.kind);
    }
    // The check of the tab's pending save runs while the probe waits.
    const pending = await this.#checkedPending(token, tabId);
    // The checks of other tabs that waited for the port: only their badges change.
    this.#checkWaiting(token).catch(() => {});
    const sites: Site[] = [];
    const matches = new Map<string, OriginItem[]>();
    // One request at a time: a connection has at most 8 open requests (design §4.2).
    for (const frame of siteFrames(await probe)) {
      const answer = await this.#ask({ type: "ListMatching", token, origin: frame.origin });
      const failed = this.#failure(answer);
      if (failed !== null) {
        return view(failed);
      }
      let accounts: Account[] = [];
      if (typeof answer !== "string" && answer.type === "Matches") {
        matches.set(frame.origin, answer.items);
        accounts = answer.items.map((item) => this.#account(refs, item, frame));
      }
      sites.push({
        origin: frame.origin,
        frame: `f${this.#nextRef++}`,
        secure: frame.origin.startsWith("https:"),
        accounts,
      });
    }
    if (pending === undefined) {
      return view("ready", sites);
    }
    // The accounts of the pending save's origin, also when no frame of it has a form now: after
    // a working login the form is usually gone (design §7.4 step 4).
    let siteItems = matches.get(pending.origin);
    if (siteItems === undefined) {
      const answer = await this.#ask({ type: "ListMatching", token, origin: pending.origin });
      const failed = this.#failure(answer);
      if (failed !== null) {
        return view(failed);
      }
      if (typeof answer === "string" || answer.type !== "Matches") {
        // Without them, the popup could not offer Update for a typed username that exists.
        return view("ready", sites);
      }
      siteItems = answer.items;
    }
    const prompt = await this.#pendingView(refs, pending, status.vaults, siteItems);
    return { ...view("ready", sites), pending: prompt };
  }

  /** The decided pending save of `tabId` with the answer of its check (it runs now if it waits);
   * `undefined` when there is none, or when its check got no answer. */
  async #checkedPending(token: Token, tabId: number): Promise<Pending | undefined> {
    let pending = shown(await this.#pending.update(), tabId);
    if (pending?.check === "waiting") {
      await this.#check(token, pending.id);
      pending = shown(await this.#pending.update(), tabId);
    }
    return pending?.check === "new" || pending?.check === "changed" ? pending : undefined;
  }

  /** The popup's view of a pending save whose check has an answer. Its accounts get refs bound to
   * the pending save; they do not fill. */
  async #pendingView(
    refs: Map<string, Target>,
    pending: Pending,
    vaults: VaultRow[],
    siteItems: OriginItem[],
  ): Promise<PendingView> {
    const secure = pending.origin.startsWith("https:");
    const account = (item: Item) =>
      this.#shown(
        this.#newRef(refs, {
          vaultId: item.vault_id,
          entryId: item.entry_id,
          frame: null,
          secure,
          username: item.username,
          pending: pending.id,
        }),
        item,
      );
    const prompt: PendingView = {
      id: pending.id,
      site: siteName(pending.origin),
      kind: pending.check === "changed" ? "changed" : "new",
      username: pending.username,
      vaults: vaults.map((vault) => ({ id: vault.vault_id, name: vault.name })),
      candidates: pending.items.map(account),
      siteAccounts: siteItems.map(account),
    };
    const lastVault = await readLastVault();
    if (lastVault !== null && vaults.some((vault) => vault.vault_id === lastVault)) {
      prompt.lastVault = lastVault;
    }
    return prompt;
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
      const ref = this.#newRef(view.refs, {
        vaultId,
        entryId,
        frame: null,
        secure: false,
        username: item.username,
        pending: null,
      });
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
    this.#pairLocked = false;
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

  /** Saves the pending save `id` (a `new` one) as a new Login in `vaultId`, with the typed
   * `username` and the stored password. */
  async save(id: string, vaultId: VaultId, username: string): Promise<Done> {
    if (!VAULT_ID.test(vaultId)) {
      return { ok: false };
    }
    const token = await getToken();
    if (token === null) {
      return { ok: false };
    }
    const pending = await this.#take(id, ["new"]);
    if (pending === null) {
      return { ok: false };
    }
    const answer = await this.#ask({
      type: "SaveCredential",
      token,
      origin: pending.origin,
      vault_id: vaultId,
      username,
      password: toHex(pending.password),
    });
    if (typeof answer === "string" || answer.type !== "Saved") {
      this.#refreshOnUnpaired(answer);
      return { ok: false };
    }
    await writeLastVault(vaultId);
    return { ok: true };
  }

  /** Sets the stored password of the pending save `id` on the entry of `ref` (a candidate or an
   * account of its site), with that entry's exact stored username (design §7.4 step 4). */
  async update(id: string, ref: string): Promise<Done> {
    const token = await getToken();
    if (token === null) {
      return { ok: false };
    }
    const target = this.#view?.refs.get(ref);
    if (target === undefined || target.pending !== id) {
      return { ok: false };
    }
    const pending = await this.#take(id, ["new", "changed"]);
    if (pending === null) {
      return { ok: false };
    }
    const answer = await this.#ask({
      type: "UpdatePassword",
      token,
      vault_id: target.vaultId,
      entry_id: target.entryId,
      origin: pending.origin,
      username: target.username,
      password: toHex(pending.password),
    });
    this.#refreshOnUnpaired(answer);
    return { ok: typeof answer !== "string" && answer.type === "Updated" };
  }

  /** Drops the pending save `id`. */
  async notNow(id: string): Promise<Done> {
    return { ok: (await this.#take(id)) !== null };
  }

  /**
   * Sends `CheckLogin` for each decided pending save whose check waits, when the port is open and
   * p2pass is unlocked. A capture never opens the port: the check then waits for the popup to
   * open it, or for `Unlocked` (design §7.4 step 3). An open popup is asked to refresh when a
   * check has an answer.
   *
   * `starting` (the pending saves that a decision made ready now) count in `checking()` from this
   * call on, before its first await, so that the decision's badges leave them out: a check that
   * runs now does not wait (ruling R19). They count until the call ends.
   */
  async checkPending(starting: readonly string[] = []): Promise<void> {
    if (!this.#port.isOpen || this.#port.locked !== false) {
      return;
    }
    for (const id of starting) {
      this.#starting.set(id, (this.#starting.get(id) ?? 0) + 1);
    }
    try {
      const token = await getToken();
      if (token !== null && (await this.#checkWaiting(token))) {
        this.#notify();
      }
    } finally {
      for (const id of starting) {
        const count = (this.#starting.get(id) ?? 1) - 1;
        if (count > 0) {
          this.#starting.set(id, count);
        } else {
          this.#starting.delete(id);
        }
      }
      if (starting.length > 0) {
        this.#checksChanged();
      }
    }
  }

  /** The ids of the pending saves whose check runs now (`CheckLogin` is sent or about to be).
   * Their badge waits for the answer (design §7.4 step 3, ruling R19). */
  checking(): ReadonlySet<string> {
    return new Set([...this.#starting.keys(), ...this.#checks.keys()]);
  }

  /** The checks of every pending save whose check waits, one at a time. Gives whether a pending
   * save changed. */
  async #checkWaiting(token: Token): Promise<boolean> {
    let changed = false;
    for (const pending of waitingChecks(await this.#pending.update())) {
      changed = (await this.#check(token, pending.id)) || changed;
    }
    return changed;
  }

  /** The check of the pending save `id`; a check that runs already is not sent again. Gives
   * whether the pending save changed. */
  #check(token: Token, id: string): Promise<boolean> {
    let running = this.#checks.get(id);
    if (running === undefined) {
      running = this.#runCheck(token, id)
        .catch(() => false)
        .finally(() => {
          this.#checks.delete(id);
          this.#checksChanged();
        });
      this.#checks.set(id, running);
      this.#checksChanged();
    }
    return running;
  }

  async #runCheck(token: Token, id: string): Promise<boolean> {
    const pending = waitingChecks(await this.#pending.update()).find((p) => p.id === id);
    // No await from this test to the send: the check never opens the port.
    if (pending === undefined || !this.#port.isOpen || this.#port.locked !== false) {
      return false;
    }
    const current = pending.currentPassword;
    const answer = await this.#ask({
      type: "CheckLogin",
      token,
      origin: pending.origin,
      username: pending.username,
      password: toHex(pending.password),
      current_password: current === null ? null : toHex(current),
    });
    if (typeof answer === "string") {
      // `Stale`, `Disconnected` or `TooLarge` (not sent): the check waits for the next popup
      // open.
      return false;
    }
    if (answer.type === "LoginCheck") {
      // Only the pending save with this id, if it is still there (design §6.1).
      await this.#pending.update((state) => applyCheck(state, id, answer));
      return true;
    }
    if (answer.type === "Refused") {
      // p2pass cannot use this origin: it would refuse the save too.
      await this.#pending.update((state) => take(state, id).state);
      return true;
    }
    // `Locked`, `Busy`, `NotFound`, `Unpaired`, `ProtocolError`: the check waits.
    this.#refreshOnUnpaired(answer);
    return false;
  }

  /** Removes the decided pending save `id` when its check is one of `checks`, and gives it. An
   * action takes it before its request: a write whose answer is lost may have happened, so a
   * second click must find nothing to send again. */
  async #take(id: string, checks?: readonly CheckState[]): Promise<Pending | null> {
    const taken: { pending: Pending | null } = { pending: null };
    await this.#pending.update((state) => {
      const result = take(state, id, checks);
      taken.pending = result.pending;
      return result.state;
    });
    return taken.pending;
  }

  /** The kind of state and the vaults from `Status`: one more try after an answer that says
   * nothing about the state (a stale answer, `NotFound` for a store error, `Busy`, a
   * `ProtocolError`). */
  async #status(token: string): Promise<{ kind: StateKind; vaults: VaultRow[] }> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const answer = await this.#ask({ type: "Status", token });
      const failed = this.#failure(answer);
      if (failed !== null) {
        return { kind: failed, vaults: [] };
      }
      if (typeof answer !== "string" && answer.type === "Status") {
        if (answer.locked) {
          return { kind: "locked", vaults: [] };
        }
        const kind = answer.vaults.length === 0 ? "no-vaults" : "ready";
        return { kind, vaults: answer.vaults };
      }
    }
    // p2pass gave no state: the popup asks to open it again (designer's room).
    return { kind: "not-running", vaults: [] };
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
      this.#pairLocked = paired.type === "Locked";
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

  #account(refs: Map<string, Target>, item: OriginItem, frame: FrameRef): Account {
    const ref = this.#newRef(refs, {
      vaultId: item.vault_id,
      entryId: item.entry_id,
      frame,
      secure: item.secure,
      username: item.username,
      pending: null,
    });
    return this.#shown(ref, item);
  }

  #shown(ref: string, item: Item): Account {
    return { ref, title: item.title, username: item.username, vaultName: item.vault_name };
  }
}

/** The view of a pending save whose check waits for the unlock: no vault and no account, as
 * p2pass is locked. */
function waitingView(pending: Pending): PendingView {
  return {
    id: pending.id,
    site: siteName(pending.origin),
    kind: "waiting",
    username: pending.username,
    vaults: [],
    candidates: [],
    siteAccounts: [],
  };
}

async function readLastVault(): Promise<VaultId | null> {
  try {
    const value = (await chrome.storage.local.get(LAST_VAULT))[LAST_VAULT];
    return typeof value === "string" ? value : null;
  } catch {
    return null;
  }
}

async function writeLastVault(vaultId: VaultId): Promise<void> {
  try {
    await chrome.storage.local.set({ [LAST_VAULT]: vaultId });
  } catch {
    // The next prompt selects no vault.
  }
}
