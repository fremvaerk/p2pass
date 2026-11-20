// The messages inside the extension (design 2026-11-19 §6.1): a content script sends to the
// background on a port of its own (`chrome.runtime.connect` with the name `CONTENT_PORT`, one port
// for each message, which the background closes); the popup sends to the background with
// `chrome.runtime.sendMessage`; the background sends to one frame with `chrome.tabs.sendMessage`
// and to the popup with `chrome.runtime.sendMessage`. The background accepts each message only
// from the context that may send it (`background/contexts.ts`).
//
// Why a port for the content scripts: Chrome gives a `chrome.runtime.sendMessage` message to every
// extension page with an `onMessage` listener, the popup too, so a `Captured` message with its
// passwords would reach an open popup. A port goes only to a context with an `onConnect` listener,
// and only the background has one. One port for each message: Chrome sets `port.sender` at the
// connect, so a port that stays open would keep an old `documentLifecycle` (a prerendered page
// that the tab shows later, a `pagehide` report of a document that goes away).
//
// The popup receives no password: no type of an answer to the popup has a password field, and it
// names an account by a `ref` that the background gave it, never by an origin or a frame.

import type { VaultId } from "./protocol.ts";

/** The name of the port of each content script message. */
export const CONTENT_PORT = "p2pass-content";

/** Content → background: this frame has a login form (the answer to `Probe`, or on its own when a
 * form first appears). No data: the background takes the frame from the sender. */
export type RegisterFrame = { type: "RegisterFrame" };
/** Content → background: whether the frame shows a visible password field (design §7.4). */
export type PageState = { type: "PageState"; has_password_field: boolean };
/** Content → background: the values of a login form at a trusted submit (design §7.4). */
export type Captured = {
  type: "Captured";
  username: string;
  password: string;
  current_password: string | null;
};
export type ContentMessage = RegisterFrame | PageState | Captured;

/** Background → each frame of a tab: frames with a login form answer with `RegisterFrame`. */
export type Probe = { type: "Probe" };
/** Background → one frame and document: fill the login form. */
export type Fill = { type: "Fill"; username: string; password: string };
/** Background → each frame of a tab, after a new top document: send `PageState` now, also when
 * the answer did not change (design §7.4 step 2, ruling R15). */
export type ReportPageState = { type: "ReportPageState" };
export type ToContent = Probe | Fill | ReportPageState;

/** Popup → background. The answer comes through `sendResponse`; it is `undefined` when the
 * background failed. */
export type PopupMessage =
  /** Answer: `StateView`. `tab` is the target tab: the `tab` query of the popup's URL when it has
   * one, else the active tab of the popup's window. */
  | { type: "PopupState"; tab: number }
  /** Answer: `Done`. */
  | { type: "PopupFill"; ref: string }
  /** Answer: `SearchView`. */
  | { type: "PopupSearch"; query: string }
  /** Answer: `Done` at once; the background waits for the desktop's answer itself. */
  | { type: "PopupPair"; label: string }
  /** Answer: `Done`. */
  | { type: "PopupOpenEntry"; ref: string }
  /** Answer: `Done`. */
  | { type: "PopupShowApp" }
  /** The pending save (Task 14). */
  | { type: "PopupSave"; id: string; vaultId: VaultId; username: string }
  | { type: "PopupUpdate"; id: string; ref: string }
  | { type: "PopupNotNow"; id: string };

/** Background → popup: the state changed (a push, the end of a pairing); an open popup asks for
 * `PopupState` again. No data. */
export type Refresh = { type: "Refresh" };

/** An account that the popup shows. `ref` is an opaque id that the background maps to the entry
 * and, for an account of a site, to the frame of that site. */
export type Account = { ref: string; title: string; username: string; vaultName: string };

/** The accounts of one origin of the target tab. `frame` is an opaque id of the frame that a fill
 * goes to; `secure` is false for an `http:` origin. */
export type Site = { origin: string; frame: string; secure: boolean; accounts: Account[] };

/** A pending save (design §7.4; Task 14). */
export type PendingView = {
  id: string;
  site: string;
  kind: "new" | "changed" | "waiting";
  username: string;
  vaults: { id: VaultId; name: string }[];
  lastVault?: VaultId;
  candidates: Account[];
  siteAccounts: Account[];
};

export type StateKind = "not-running" | "not-paired" | "pairing" | "locked" | "no-vaults" | "ready";

/** The answer to `PopupState`. `sites` is empty unless `kind` is `ready`. */
export type StateView = { kind: StateKind; sites: Site[]; pending?: PendingView };

/** A search result: `fillable` when the entry is also an account of a site of the target tab (its
 * `ref` is then that account's ref, and `secure` is that site's). */
export type SearchResult = Account & { fillable: boolean; secure?: boolean };

export type SearchView = { results: SearchResult[]; truncated: boolean };

/** The answer to an action: `ok` is false when it did not happen. */
export type Done = { ok: boolean };
