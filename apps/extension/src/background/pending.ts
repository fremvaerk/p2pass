// The pending saves and the success sign (design 2026-11-19 §7.4 steps 2 and 3, §6.1 "Stale
// answers"). At most one pending save per tab: the latest capture wins. The functions here are
// pure: they take the time as `now` and give a new state; `main.ts` keeps the state in
// `chrome.storage.session` and runs them. The state holds the captured password (a secret): it
// never goes to `chrome.storage.local`, to a log line or to the popup.

import type { Captured } from "../shared/internal.ts";
import type { Item, LoginStatus } from "../shared/protocol.ts";

/** The decision comes this long after the capture, in ms. */
export const DECISION_MS = 15_000;
/** At the decision, the form must be gone for at least this long, in ms. */
export const SETTLE_MS = 3_000;
/** A pending save is dropped this long after its capture, in ms. */
export const EXPIRY_MS = 600_000;

/** `Watching` from the capture; `Gone` when no frame of the tab shows a visible password field;
 * `Back` when one shows again after `Gone` (final: the pending save is dropped at once). */
export type SignState = "Watching" | "Gone" | "Back";

/** `waiting` until the desktop's `LoginCheck` answer (and always before the decision). A `known`
 * answer drops the pending save. */
export type CheckState = "waiting" | "known" | "new" | "changed";

export type Pending = {
  /** A new id at each capture; the popup names the pending save by it. */
  id: string;
  tabId: number;
  /** The capturing frame's origin and document, from the sender that Chrome set. */
  origin: string;
  documentId: string;
  username: string;
  password: string;
  currentPassword: string | null;
  capturedAt: number;
  sign: SignState;
  /** When `Gone` started. */
  goneSince: number | null;
  /** The latest report of each document of the tab (any origin), by document id. */
  frames: Record<string, { top: boolean; visible: boolean }>;
  /** The decision was made and the sign held. Before it, nothing of the pending save shows. */
  decided: boolean;
  check: CheckState;
  /** The candidates of a `Changed` answer, else empty. */
  items: Item[];
};

/** The pending saves by tab id. JSON-safe, so that it can be stored as it is. */
export type PendingState = Record<string, Pending>;

/** The frame of a `Captured` message, from its sender. */
export type CaptureSender = { origin: string; documentId: string; frameId: number };

/** The answer of a `LoginCheck`. */
export type CheckAnswer = { status: LoginStatus; items: Item[] };

function newId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function without(state: PendingState, key: string): PendingState {
  if (!Object.hasOwn(state, key)) {
    return state;
  }
  const next = { ...state };
  delete next[key];
  return next;
}

/** The pending save with `id`, if there is one. */
function find(state: PendingState, id: string): Pending | undefined {
  return Object.values(state).find((pending) => pending.id === id);
}

/** A capture on tab `tabId` replaces the tab's pending save. An empty `current_password` (the
 * first of the change form's fields was empty) is no current password. */
export function onCapture(
  state: PendingState,
  tabId: number,
  captured: Omit<Captured, "type">,
  sender: CaptureSender,
  now: number,
): PendingState {
  const pending: Pending = {
    id: newId(),
    tabId,
    origin: sender.origin,
    documentId: sender.documentId,
    username: captured.username,
    password: captured.password,
    currentPassword: captured.current_password === "" ? null : captured.current_password,
    capturedAt: now,
    sign: "Watching",
    goneSince: null,
    frames: { [sender.documentId]: { top: sender.frameId === 0, visible: true } },
    decided: false,
    check: "waiting",
    items: [],
  };
  return { ...state, [String(tabId)]: pending };
}

/**
 * A frame of tab `tabId` reports whether it shows a visible password field. Only an undecided
 * pending save watches: after the decision, the sign no longer changes. A top frame with a new
 * document removes the entries of the tab's earlier documents (they are gone with the old page).
 */
export function onPageState(
  state: PendingState,
  tabId: number,
  frame: { documentId: string; top: boolean },
  hasPasswordField: boolean,
  now: number,
): PendingState {
  const key = String(tabId);
  const pending = state[key];
  if (pending === undefined || pending.decided) {
    return state;
  }
  if (pending.sign === "Gone" && hasPasswordField) {
    // Back: final.
    return without(state, key);
  }
  const frames =
    frame.top && !Object.hasOwn(pending.frames, frame.documentId) ? {} : { ...pending.frames };
  frames[frame.documentId] = { top: frame.top, visible: hasPasswordField };
  let { sign, goneSince } = pending;
  if (sign === "Watching" && Object.values(frames).every((entry) => !entry.visible)) {
    sign = "Gone";
    goneSince = now;
  }
  return { ...state, [key]: { ...pending, frames, sign, goneSince } };
}

/**
 * The decision of each pending save whose time (`capturedAt + DECISION_MS`) has come, from the
 * stored times, so that a late call gives the result of a call on time. The sign holds when it is
 * `Gone` and was `Gone` for `SETTLE_MS` at the decision time: the pending save is `ready` (its
 * check waits). Else it is dropped.
 */
export function decide(
  state: PendingState,
  now: number,
): { state: PendingState; ready: Pending[]; dropped: string[] } {
  const ready: Pending[] = [];
  const dropped: string[] = [];
  let next = state;
  for (const [key, pending] of Object.entries(state)) {
    const at = pending.capturedAt + DECISION_MS;
    if (pending.decided || now < at) {
      continue;
    }
    next = next === state ? { ...state } : next;
    const settled = pending.goneSince !== null && pending.goneSince <= at - SETTLE_MS;
    if (pending.sign === "Gone" && settled) {
      const decided: Pending = { ...pending, decided: true, check: "waiting" };
      next[key] = decided;
      ready.push(decided);
    } else {
      delete next[key];
      dropped.push(pending.id);
    }
  }
  return { state: next, ready, dropped };
}

/** Drops each pending save that is `EXPIRY_MS` old. */
export function expire(
  state: PendingState,
  now: number,
): { state: PendingState; dropped: string[] } {
  const dropped: string[] = [];
  let next = state;
  for (const [key, pending] of Object.entries(state)) {
    if (now - pending.capturedAt >= EXPIRY_MS) {
      next = without(next, key);
      dropped.push(pending.id);
    }
  }
  return { state: next, dropped };
}

/** `decide`, then `expire`: the first step of every use of the state. */
export function advance(
  state: PendingState,
  now: number,
): { state: PendingState; ready: Pending[]; dropped: string[] } {
  const decided = decide(state, now);
  const expired = expire(decided.state, now);
  return {
    state: expired.state,
    ready: decided.ready.filter((pending) => !expired.dropped.includes(pending.id)),
    dropped: [...decided.dropped, ...expired.dropped],
  };
}

/** The earliest decision time of an undecided pending save; `null` when there is none. */
export function nextDecision(state: PendingState): number | null {
  let next: number | null = null;
  for (const pending of Object.values(state)) {
    if (!pending.decided) {
      const at = pending.capturedAt + DECISION_MS;
      next = next === null || at < next ? at : next;
    }
  }
  return next;
}

export function onTabClosed(state: PendingState, tabId: number): PendingState {
  return without(state, String(tabId));
}

/** The desktop sent `Locked`: every pending save is dropped. */
export function onLocked(_state: PendingState): PendingState {
  return {};
}

/** The native port closed (the app quit): every pending save is dropped. */
export function onPortClosed(_state: PendingState): PendingState {
  return {};
}

/** The answer to the check of the pending save `id`. It changes only that pending save, and only
 * after its decision: an old answer cannot change or remove a newer capture. */
export function applyCheck(state: PendingState, id: string, answer: CheckAnswer): PendingState {
  const pending = find(state, id);
  if (pending === undefined || !pending.decided) {
    return state;
  }
  const key = String(pending.tabId);
  switch (answer.status) {
    case "Known":
      return without(state, key);
    case "New":
      return { ...state, [key]: { ...pending, check: "new", items: [] } };
    case "Changed":
      return { ...state, [key]: { ...pending, check: "changed", items: answer.items } };
  }
}

/** Removes the decided pending save `id` and gives it, when its check is one of `checks`. An
 * action takes it before its request, so that a second click finds nothing to send again. */
export function take(
  state: PendingState,
  id: string,
  checks: readonly CheckState[] = ["waiting", "new", "changed"],
): { state: PendingState; pending: Pending | null } {
  const pending = find(state, id);
  if (pending === undefined || !pending.decided || !checks.includes(pending.check)) {
    return { state, pending: null };
  }
  return { state: without(state, String(pending.tabId)), pending };
}

/** The pending save of `tabId` that the popup may show: only after its decision. */
export function shown(state: PendingState, tabId: number): Pending | undefined {
  const pending = state[String(tabId)];
  return pending?.decided ? pending : undefined;
}

/** The decided pending saves whose check waits. */
export function waitingChecks(state: PendingState): Pending[] {
  return Object.values(state).filter((pending) => pending.decided && pending.check === "waiting");
}

/** The tabs whose toolbar icon shows the badge: a decided pending save that is new, changed or
 * whose check waits. */
export function badgeTabs(state: PendingState): number[] {
  return Object.values(state)
    .filter((pending) => pending.decided && pending.check !== "known")
    .map((pending) => pending.tabId);
}
