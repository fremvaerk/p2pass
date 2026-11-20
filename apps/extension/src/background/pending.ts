// The pending saves and the success sign (design 2026-11-19 §7.4 steps 2 and 3, §6.1 "Stale
// answers"). At most one pending save per tab: the latest capture wins. The functions here are
// pure: they take the time as `now` and give a new state; `main.ts` keeps the state in
// `chrome.storage.session` and runs them. The state holds the captured password (a secret): it
// never goes to `chrome.storage.local`, to a log line or to the popup.
//
// The success sign reads a table of the page state reports of each tab's frames, kept also when
// the tab has no pending save (ruling R15): a frame reports only at its load and at a change, so
// a frame that showed a password field before the capture must still count after it.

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
  /** The decision was made and the sign held. Before it, nothing of the pending save shows. */
  decided: boolean;
  check: CheckState;
  /** The candidates of a `Changed` answer, else empty. */
  items: Item[];
};

/** The latest report of a frame: its document, and whether it shows a visible password field. */
export type FrameReport = { documentId: string; top: boolean; visible: boolean };

/**
 * The state that `main.ts` stores. JSON-safe, so that it can be stored as it is.
 * - `pending`: the pending save of each tab, by tab id.
 * - `frames`: by tab id, then by frame id (Chrome's, from the sender), the latest report of the
 *   top frame and of each other frame whose latest report shows a field. A frame that shows none
 *   cannot stop `Gone`, so only the top frame keeps such an entry (its document tells a new top
 *   document).
 */
export type PendingState = {
  pending: Record<string, Pending>;
  frames: Record<string, Record<string, FrameReport>>;
};

/** The frame of a `Captured` message, from its sender. */
export type CaptureSender = { origin: string; documentId: string; frameId: number };

/** The frame of a `PageState` message, from its sender. `active`: Chrome's
 * `sender.documentLifecycle` is `"active"`; a `pagehide` report of an old or removed document is
 * not (`"pending_deletion"`, `"cached"`), nor is a prerendered page (`"prerender"`). */
export type ReportSender = { documentId: string; frameId: number; active: boolean };

/** The answer of a `LoginCheck`. */
export type CheckAnswer = { status: LoginStatus; items: Item[] };

export function emptyState(): PendingState {
  return { pending: {}, frames: {} };
}

function newId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function without<T>(record: Record<string, T>, key: string): Record<string, T> {
  if (!Object.hasOwn(record, key)) {
    return record;
  }
  const next = { ...record };
  delete next[key];
  return next;
}

function withPending(state: PendingState, pending: Record<string, Pending>): PendingState {
  return pending === state.pending ? state : { ...state, pending };
}

/** The pending save with `id`, if there is one. */
function find(state: PendingState, id: string): Pending | undefined {
  return Object.values(state.pending).find((pending) => pending.id === id);
}

/** Records `report` as the latest of frame `frameId` (a new document of a frame replaces its old
 * one). A frame other than the top one that shows no field has no entry. */
function record(
  frames: Record<string, FrameReport>,
  frameId: number,
  report: FrameReport,
): Record<string, FrameReport> {
  const key = String(frameId);
  if (!report.top && !report.visible) {
    return without(frames, key);
  }
  return { ...frames, [key]: report };
}

/** A capture on tab `tabId` replaces the tab's pending save. The capturing frame counts as one
 * that shows the form (design §7.4 step 2: the form is visible at the capture) until it reports
 * again. An empty `current_password` (the first of the change form's fields was empty) is no
 * current password. */
export function onCapture(
  state: PendingState,
  tabId: number,
  captured: Omit<Captured, "type">,
  sender: CaptureSender,
  now: number,
): PendingState {
  const key = String(tabId);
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
    decided: false,
    check: "waiting",
    items: [],
  };
  const report = { documentId: sender.documentId, top: sender.frameId === 0, visible: true };
  return {
    pending: { ...state.pending, [key]: pending },
    frames: { ...state.frames, [key]: record(state.frames[key] ?? {}, sender.frameId, report) },
  };
}

/**
 * A frame of tab `tabId` reports whether it shows a visible password field. The report goes into
 * the tab's table, also without a pending save. A top frame with a new document removes the
 * entries of the other frames (they are gone with the old page), and `askFrames` is then true:
 * every frame of the tab must report again, because a frame of the new page that reported before
 * the top frame did would else be lost.
 *
 * A report of a document that is not active changes only the entry of that same document (a
 * removed frame's own `pagehide`); for any other entry it changes nothing, so that a late report
 * of a frame's old document cannot remove or change its new document's entry, or count as a new
 * top document.
 *
 * Only an undecided pending save watches; after the decision the sign no longer changes. `Gone`
 * + a report of a visible field: `Back`, the pending save is dropped at once. `Watching` → `Gone`
 * when no entry of the table shows a field.
 */
export function onPageState(
  state: PendingState,
  tabId: number,
  frame: ReportSender,
  hasPasswordField: boolean,
  now: number,
): { state: PendingState; askFrames: boolean } {
  const key = String(tabId);
  const top = frame.frameId === 0;
  const before = state.frames[key] ?? {};
  if (!frame.active && before[String(frame.frameId)]?.documentId !== frame.documentId) {
    return { state, askFrames: false };
  }
  const askFrames = top && before["0"]?.documentId !== frame.documentId;
  const report = { documentId: frame.documentId, top, visible: hasPasswordField };
  const frames = record(askFrames ? {} : before, frame.frameId, report);
  let pending = state.pending;
  const current = pending[key];
  if (current !== undefined && !current.decided) {
    if (current.sign === "Gone" && hasPasswordField) {
      pending = without(pending, key);
    } else if (current.sign === "Watching" && Object.values(frames).every((f) => !f.visible)) {
      pending = { ...pending, [key]: { ...current, sign: "Gone", goneSince: now } };
    }
  }
  return { state: { pending, frames: { ...state.frames, [key]: frames } }, askFrames };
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
  let next = state.pending;
  for (const [key, pending] of Object.entries(state.pending)) {
    const at = pending.capturedAt + DECISION_MS;
    if (pending.decided || now < at) {
      continue;
    }
    next = next === state.pending ? { ...state.pending } : next;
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
  return { state: withPending(state, next), ready, dropped };
}

/** Drops each pending save that is `EXPIRY_MS` old. */
export function expire(
  state: PendingState,
  now: number,
): { state: PendingState; dropped: string[] } {
  const dropped: string[] = [];
  let next = state.pending;
  for (const [key, pending] of Object.entries(state.pending)) {
    if (now - pending.capturedAt >= EXPIRY_MS) {
      next = without(next, key);
      dropped.push(pending.id);
    }
  }
  return { state: withPending(state, next), dropped };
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
  for (const pending of Object.values(state.pending)) {
    if (!pending.decided) {
      const at = pending.capturedAt + DECISION_MS;
      next = next === null || at < next ? at : next;
    }
  }
  return next;
}

/** The tab closed: its pending save and its frames are gone. */
export function onTabClosed(state: PendingState, tabId: number): PendingState {
  const key = String(tabId);
  const pending = without(state.pending, key);
  const frames = without(state.frames, key);
  return pending === state.pending && frames === state.frames ? state : { pending, frames };
}

/** The desktop sent `Locked`: every pending save is dropped (the frames stay). */
export function onLocked(state: PendingState): PendingState {
  return withPending(state, {});
}

/** The native port closed: every pending save is dropped (the frames stay). */
export function onPortClosed(state: PendingState): PendingState {
  return withPending(state, {});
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
      return withPending(state, without(state.pending, key));
    case "New": {
      const fresh: Pending = { ...pending, check: "new", items: [] };
      return withPending(state, { ...state.pending, [key]: fresh });
    }
    case "Changed": {
      const changed: Pending = { ...pending, check: "changed", items: answer.items };
      return withPending(state, { ...state.pending, [key]: changed });
    }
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
  return { state: withPending(state, without(state.pending, String(pending.tabId))), pending };
}

/** The pending save of `tabId` that the popup may show: only after its decision. */
export function shown(state: PendingState, tabId: number): Pending | undefined {
  const pending = state.pending[String(tabId)];
  return pending?.decided ? pending : undefined;
}

/** The decided pending saves whose check waits. */
export function waitingChecks(state: PendingState): Pending[] {
  return Object.values(state.pending).filter((p) => p.decided && p.check === "waiting");
}

/** The tabs whose toolbar icon shows the badge: a decided pending save that is new or changed,
 * or whose check waits (design §7.4 step 3). A check that runs now (its id in `checking`) does not
 * wait: its badge comes with a `New` or `Changed` answer, never for a `Known` one, and when it
 * ends without an answer (ruling R19). */
export function badgeTabs(state: PendingState, checking: ReadonlySet<string> = new Set()): number[] {
  return Object.values(state.pending)
    .filter(
      (pending) =>
        pending.decided &&
        (pending.check === "new" ||
          pending.check === "changed" ||
          (pending.check === "waiting" && !checking.has(pending.id))),
    )
    .map((pending) => pending.tabId);
}
