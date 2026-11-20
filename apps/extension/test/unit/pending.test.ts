import assert from "node:assert/strict";
import { test } from "node:test";

import {
  DECISION_MS,
  EXPIRY_MS,
  SETTLE_MS,
  advance,
  applyCheck,
  badgeTabs,
  decide,
  emptyState,
  expire,
  nextDecision,
  onCapture,
  onLocked,
  onPageState,
  onPortClosed,
  onTabClosed,
  shown,
  take,
} from "../../src/background/pending.ts";

const TAB = 7;
const OTHER_TAB = 8;
const T0 = 1_800_000_000_000;
const ORIGIN = "https://a.example";
const TOP = { origin: ORIGIN, documentId: "D0", frameId: 0 };
const IFRAME = { origin: "https://b.example", documentId: "DI", frameId: 3 };
const captured = { username: "alice", password: "s3cret Pa55", current_password: null };
const item = {
  vault_id: "1a".repeat(32),
  vault_name: "Work",
  entry_id: "21".repeat(16),
  title: "A site",
  username: "alice",
  secure: true,
};

/** A capture on the top frame of `TAB` at `T0`. */
function captureAt(state: any = emptyState(), tabId = TAB, at = T0) {
  return onCapture(state, tabId, captured, TOP, at);
}

/** The report of frame `frameId` (document `documentId`) of `tabId` at `T0 + ms`. */
function report(state: any, frameId: number, documentId: string, visible: boolean, ms: number, tabId = TAB) {
  return onPageState(state, tabId, { frameId, documentId, active: true }, visible, T0 + ms).state;
}

/** The report of a document that is not active any more (a `pagehide` of an old or removed
 * document, as `sender.documentLifecycle` tells). */
function lateReport(state: any, frameId: number, documentId: string, visible: boolean, ms: number) {
  return onPageState(state, TAB, { frameId, documentId, active: false }, visible, T0 + ms);
}

/** The capturing top frame shows no password field at `T0 + ms`. */
function goneAt(state: any, ms: number, tabId = TAB) {
  return report(state, 0, "D0", false, ms, tabId);
}

const of = (state: any, tabId = TAB) => state.pending[String(tabId)];

test("a capture records the sender's origin and document, and a new id each time", () => {
  const state = captureAt();
  const pending = of(state);
  assert.equal(pending.tabId, TAB);
  assert.equal(pending.origin, ORIGIN);
  assert.equal(pending.documentId, "D0");
  assert.equal(pending.username, "alice");
  assert.equal(pending.password, "s3cret Pa55");
  assert.equal(pending.currentPassword, null);
  assert.equal(pending.capturedAt, T0);
  assert.equal(pending.sign, "Watching");
  assert.equal(pending.goneSince, null);
  assert.equal(pending.decided, false);
  assert.equal(pending.check, "waiting");
  assert.deepEqual(pending.items, []);
  assert.equal(typeof pending.id, "string");
  assert.notEqual(of(captureAt()).id, pending.id);
  // The capturing frame counts as one that shows the form.
  assert.deepEqual(state.frames[String(TAB)], { 0: { documentId: "D0", top: true, visible: true } });
});

test("empty_current_password_is_none", () => {
  const empty = onCapture(emptyState(), TAB, { ...captured, current_password: "" }, TOP, T0);
  assert.equal(of(empty).currentPassword, null);
  const old = onCapture(emptyState(), TAB, { ...captured, current_password: "old" }, TOP, T0);
  assert.equal(of(old).currentPassword, "old");
});

test("watching_ignores_visible_field", () => {
  const state = report(captureAt(), 0, "D0", true, 1000);
  assert.equal(of(state).sign, "Watching");
  assert.equal(of(state).goneSince, null);
  const { ready, dropped } = decide(state, T0 + DECISION_MS);
  assert.deepEqual(ready, []);
  assert.deepEqual(dropped, [of(state).id]);
});

test("gone_then_decided_ready", () => {
  let state = goneAt(captureAt(), 1000);
  assert.equal(of(state).sign, "Gone");
  assert.equal(of(state).goneSince, T0 + 1000);
  const id = of(state).id;
  // Before the decision time, nothing is decided.
  const early = decide(state, T0 + DECISION_MS - 1);
  assert.deepEqual(early, { state, ready: [], dropped: [] });
  const result = decide(state, T0 + DECISION_MS);
  assert.deepEqual(result.dropped, []);
  assert.deepEqual(result.ready.map((p: any) => p.id), [id]);
  state = result.state;
  assert.equal(of(state).decided, true);
  assert.equal(of(state).check, "waiting");
  // A second decision changes nothing.
  assert.deepEqual(decide(state, T0 + DECISION_MS + 5000), { state, ready: [], dropped: [] });
});

test("gone_too_late_is_dropped", () => {
  const late = goneAt(captureAt(), 12_500);
  const result = decide(late, T0 + DECISION_MS);
  assert.deepEqual(result.ready, []);
  assert.deepEqual(result.dropped, [of(late).id]);
  assert.deepEqual(result.state.pending, {});
  // The settle time ends exactly at the decision: gone at +12 s is in time.
  const edge = goneAt(captureAt(), DECISION_MS - SETTLE_MS);
  assert.equal(decide(edge, T0 + DECISION_MS).ready.length, 1);
});

test("back_drops", () => {
  let state = goneAt(captureAt(), 1000);
  state = report(state, 0, "D0", true, 5000);
  assert.deepEqual(state.pending, {}, "dropped at once");
  assert.equal(shown(state, TAB), undefined);
  const result = advance(state, T0 + DECISION_MS);
  assert.deepEqual(result.ready, []);
  assert.deepEqual(badgeTabs(result.state), []);
});

test("back from another frame or origin also drops", () => {
  let state = goneAt(captureAt(), 1000);
  state = report(state, 9, "F9", true, 2000);
  assert.deepEqual(state.pending, {});
});

test("redirect_to_other_origin_with_password_drops", () => {
  let state = captureAt();
  // The top frame has a new document (another site's login or error form) with a visible field.
  const result = onPageState(state, TAB, { frameId: 0, documentId: "D1", active: true }, true, T0 + 1000);
  assert.equal(result.askFrames, true);
  state = result.state;
  assert.deepEqual(state.frames[String(TAB)], { 0: { documentId: "D1", top: true, visible: true } });
  assert.equal(of(state).sign, "Watching");
  const decided = decide(state, T0 + DECISION_MS);
  assert.deepEqual(decided.ready, []);
  assert.equal(decided.dropped.length, 1);
});

test("a new top document removes the old page's frames and asks every frame again", () => {
  let state = report(captureAt(), 3, "F1", true, 500);
  // The same top document again, and another frame: nobody is asked.
  assert.equal(onPageState(state, TAB, { frameId: 0, documentId: "D0", active: true }, true, T0 + 600).askFrames, false);
  assert.equal(onPageState(state, TAB, { frameId: 4, documentId: "F4", active: true }, true, T0 + 600).askFrames, false);
  // The top frame navigates: the frames of its old document are gone with it.
  const result = onPageState(state, TAB, { frameId: 0, documentId: "D1", active: true }, false, T0 + 1000);
  assert.equal(result.askFrames, true);
  state = result.state;
  assert.deepEqual(state.frames[String(TAB)], { 0: { documentId: "D1", top: true, visible: false } });
  assert.equal(of(state).sign, "Gone");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 1);
});

test("iframe_with_password_keeps_watching", () => {
  // The other frame reports first, then the capturing frame reports none.
  let state = report(captureAt(), 3, "F1", true, 500);
  state = goneAt(state, 1000);
  assert.equal(of(state).sign, "Watching");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 0);
  // The capturing frame reports none first: gone, then the other frame's field makes it Back.
  let other = goneAt(captureAt(), 500);
  other = report(other, 3, "F1", true, 1000);
  assert.deepEqual(other.pending, {});
});

test("F1: a frame that showed a field only before the capture keeps it Watching", () => {
  // The page loaded long before the capture; the other frame reported once, and never again.
  let state = report(emptyState(), 0, "D0", true, -60_000);
  state = report(state, 3, "F1", true, -59_000);
  state = captureAt(state);
  state = goneAt(state, 1000);
  assert.equal(of(state).sign, "Watching");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 0);
});

test("the table of frames is kept without a pending save, and only frames with a field", () => {
  let state = report(emptyState(), 0, "D0", false, 0);
  state = report(state, 3, "F1", true, 0);
  state = report(state, 4, "F2", false, 0);
  assert.deepEqual(state.frames[String(TAB)], {
    0: { documentId: "D0", top: true, visible: false },
    3: { documentId: "F1", top: false, visible: true },
  });
  assert.deepEqual(state.pending, {});
  // A frame that hides its field leaves the table.
  state = report(state, 3, "F1", false, 100);
  assert.deepEqual(Object.keys(state.frames[String(TAB)]), ["0"]);
});

for (const order of ["iframe first", "top first"]) {
  test(`F2: a failed iframe login whose page reloads with the iframe is dropped (${order})`, () => {
    // The top page reported at its load; the user signs in through the iframe.
    let state = report(emptyState(), 0, "DT", false, -5000);
    state = onCapture(state, TAB, captured, IFRAME, T0);
    // The login fails: the site reloads the top page, with a new login iframe (a new frame).
    const iframe = (s: any, ms: number) => onPageState(s, TAB, { frameId: 5, documentId: "DI2", active: true }, true, T0 + ms);
    const top = (s: any, ms: number) => onPageState(s, TAB, { frameId: 0, documentId: "DT2", active: true }, false, T0 + ms);
    let asked: boolean;
    if (order === "iframe first") {
      state = iframe(state, 1000).state;
      const result = top(state, 1100);
      asked = result.askFrames;
      state = result.state;
      // The background asks every frame: the iframe reports its field again.
      state = iframe(state, 1200).state;
    } else {
      const result = top(state, 1000);
      asked = result.askFrames;
      state = iframe(result.state, 1100).state;
    }
    assert.equal(asked, true);
    assert.deepEqual(state.pending, {}, "Back: dropped");
    assert.equal(decide(state, T0 + DECISION_MS).ready.length, 0);
  });
}

test("F3: an iframe login whose iframe is removed reaches Gone", () => {
  let state = report(emptyState(), 0, "DT", false, -5000);
  state = onCapture(state, TAB, captured, IFRAME, T0);
  assert.equal(of(state).sign, "Watching");
  // The page removes the iframe: its document reports no field at `pagehide`.
  state = report(state, 3, "DI", false, 1000);
  assert.equal(of(state).sign, "Gone");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 1);
});

test("F3: an iframe login whose iframe navigates (the top stays) reaches Gone", () => {
  let state = report(emptyState(), 0, "DT", false, -5000);
  state = onCapture(state, TAB, captured, IFRAME, T0);
  // A new document in the same frame replaces the frame's old one.
  const result = onPageState(state, TAB, { frameId: 3, documentId: "DI-next", active: true }, false, T0 + 1000);
  assert.equal(result.askFrames, false);
  state = result.state;
  assert.equal(of(state).sign, "Gone");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 1);
  // A new document of the frame that shows a field replaces the old entry too.
  let shows = onCapture(report(emptyState(), 0, "DT", false, -5000), TAB, captured, IFRAME, T0);
  shows = report(shows, 3, "DI-next", true, 1000);
  assert.deepEqual(shows.frames[String(TAB)]["3"], { documentId: "DI-next", top: false, visible: true });
  assert.equal(of(shows).sign, "Watching");
});

test("N2: a late report of a frame's old document does not remove its new document's entry", () => {
  let state = report(emptyState(), 0, "DT", false, -5000);
  state = onCapture(state, TAB, captured, IFRAME, T0);
  // The login inside the iframe fails: the frame's new document shows the form again.
  state = report(state, 3, "DI-err", true, 1000);
  assert.equal(of(state).sign, "Watching");
  // Then the `pagehide` of the old document arrives late.
  const late = lateReport(state, 3, "DI", false, 1100);
  assert.equal(late.askFrames, false);
  assert.deepEqual(late.state.frames[String(TAB)]["3"], { documentId: "DI-err", top: false, visible: true });
  assert.equal(of(late.state).sign, "Watching");
  assert.equal(decide(late.state, T0 + DECISION_MS).ready.length, 0);
});

test("a removed iframe reaches Gone with the report of its own document that is not active", () => {
  let state = report(emptyState(), 0, "DT", false, -5000);
  state = onCapture(state, TAB, captured, IFRAME, T0);
  state = lateReport(state, 3, "DI", false, 1000).state;
  assert.equal(of(state).sign, "Gone");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 1);
});

test("a late report of an old top document changes nothing and asks nobody", () => {
  let state = report(emptyState(), 0, "DT1", true, 0);
  state = captureAt(state);
  state = report(state, 0, "DT2", false, 1000);
  assert.equal(of(state).sign, "Gone");
  const late = lateReport(state, 0, "DT1", true, 1100);
  assert.equal(late.askFrames, false);
  assert.equal(late.state, state, "no change, no Back");
  // The `pagehide` of the current top document is its own: it counts.
  const own = lateReport(report(captureAt(), 0, "D0", true, 500), 0, "D0", false, 1000);
  assert.equal(own.askFrames, false);
  assert.equal(of(own.state).sign, "Gone");
});

test("a document that is not active and has no entry changes nothing (a prerendered page)", () => {
  const state = goneAt(captureAt(), 1000);
  const prerender = lateReport(state, 9, "P1", true, 2000);
  assert.equal(prerender.state, state);
  assert.equal(of(prerender.state).sign, "Gone");
});

test("a report of another tab changes nothing of this tab", () => {
  const state = captureAt();
  const next = report(state, 0, "E0", false, 1000, OTHER_TAB);
  assert.equal(next.pending, state.pending);
  assert.deepEqual(next.frames[String(TAB)], state.frames[String(TAB)]);
});

test("nothing_visible_before_decision", () => {
  let state = goneAt(captureAt(), 1000);
  const before = advance(state, T0 + DECISION_MS - 100);
  assert.equal(shown(before.state, TAB), undefined);
  assert.deepEqual(badgeTabs(before.state), []);
  assert.equal(take(before.state, of(state).id).pending, null, "no action before");
  state = advance(state, T0 + DECISION_MS).state;
  assert.equal(shown(state, TAB)?.id, of(state).id);
  assert.deepEqual(badgeTabs(state), [TAB]);
});

test("the badge waits for a check that runs now (ruling R19)", () => {
  const state = advance(goneAt(captureAt(), 1000), T0 + DECISION_MS).state;
  const id = of(state).id;
  // Its check waits (no running check): the badge shows.
  assert.deepEqual(badgeTabs(state, new Set()), [TAB]);
  // Its check runs now: no badge until the answer.
  assert.deepEqual(badgeTabs(state, new Set([id])), []);
  // An answer `New` or `Changed`: the badge shows, also while a check of that id still counts.
  const fresh = applyCheck(state, id, { status: "New", items: [] });
  assert.deepEqual(badgeTabs(fresh, new Set([id])), [TAB]);
  const changed = applyCheck(state, id, { status: "Changed", items: [item] });
  assert.deepEqual(badgeTabs(changed, new Set([id])), [TAB]);
});

test("decide_after_worker_restart", () => {
  // The state as it was stored at +2 s; the worker stopped and starts again at +40 s.
  const stored = JSON.parse(JSON.stringify(goneAt(captureAt(), 1000)));
  const onTime = decide(structuredClone(stored), T0 + DECISION_MS);
  const late = advance(stored, T0 + 40_000);
  assert.deepEqual(late.ready, onTime.ready);
  assert.deepEqual(late.state, onTime.state);
  // A report of a visible field that arrives at +40 s comes after the decision: no change.
  const after = report(late.state, 0, "D0", true, 40_000);
  assert.deepEqual(after.pending, late.state.pending);
  // The same for a form that was gone too late.
  const tooLate = JSON.parse(JSON.stringify(goneAt(captureAt(), 13_000)));
  assert.deepEqual(advance(tooLate, T0 + 40_000).state.pending, {});
});

test("expiry_after_ten_minutes", () => {
  const state = advance(goneAt(captureAt(), 1000), T0 + DECISION_MS).state;
  const id = of(state).id;
  assert.deepEqual(expire(state, T0 + 9 * 60_000), { state, dropped: [] });
  const expired = expire(state, T0 + EXPIRY_MS);
  assert.deepEqual(expired.dropped, [id]);
  assert.deepEqual(expired.state.pending, {});
  assert.deepEqual(advance(state, T0 + EXPIRY_MS).state.pending, {});
});

test("latest_capture_wins_and_stale_check_ignored", () => {
  const first = captureAt();
  const firstId = of(first).id;
  let state = onCapture(first, TAB, { ...captured, password: "newer" }, TOP, T0 + 1000);
  const secondId = of(state).id;
  assert.notEqual(secondId, firstId);
  assert.equal(of(state).password, "newer");
  assert.equal(Object.keys(state.pending).length, 1);
  state = goneAt(state, 2000);
  state = advance(state, T0 + 1000 + DECISION_MS).state;
  assert.equal(of(state).decided, true);
  // The answer to capture 1's check cannot remove capture 2.
  assert.equal(applyCheck(state, firstId, { status: "Known", items: [] }), state);
  const changed = applyCheck(state, secondId, { status: "Changed", items: [item] });
  assert.equal(of(changed).check, "changed");
  assert.deepEqual(of(changed).items, [item]);
  assert.equal(of(applyCheck(state, secondId, { status: "New", items: [] })).check, "new");
  assert.deepEqual(applyCheck(state, secondId, { status: "Known", items: [] }).pending, {});
});

test("a check answer for an undecided pending changes nothing", () => {
  const state = captureAt();
  assert.equal(applyCheck(state, of(state).id, { status: "New", items: [] }), state);
});

test("locked_and_port_closed_drop_all", () => {
  let state = goneAt(captureAt(), 1000);
  state = onCapture(state, OTHER_TAB, captured, { ...TOP, documentId: "E0" }, T0);
  assert.equal(Object.keys(state.pending).length, 2);
  for (const drop of [onLocked, onPortClosed]) {
    const next = drop(state);
    assert.deepEqual(next.pending, {});
    assert.deepEqual(next.frames, state.frames, "the frames stay");
  }
});

test("tab_closed_drops", () => {
  let state = captureAt();
  state = onCapture(state, OTHER_TAB, captured, { ...TOP, documentId: "E0" }, T0);
  const next = onTabClosed(state, TAB);
  assert.deepEqual(Object.keys(next.pending), [String(OTHER_TAB)]);
  assert.deepEqual(Object.keys(next.frames), [String(OTHER_TAB)], "its frames go too");
  assert.equal(onTabClosed(next, 99), next);
});

test("take gives a decided pending once, with the checks asked for", () => {
  const state = advance(goneAt(captureAt(), 1000), T0 + DECISION_MS).state;
  const id = of(state).id;
  assert.equal(take(state, "unknown").pending, null);
  assert.equal(take(state, id, ["new"]).pending, null, "the check still waits");
  const taken = take(state, id);
  assert.equal(taken.pending?.id, id);
  assert.deepEqual(taken.state.pending, {});
  const known = applyCheck(state, id, { status: "New", items: [] });
  assert.equal(take(known, id, ["new"]).pending?.id, id);
});

test("nextDecision is the earliest decision time of an undecided pending", () => {
  assert.equal(nextDecision(emptyState()), null);
  let state = captureAt();
  state = onCapture(state, OTHER_TAB, captured, { ...TOP, documentId: "E0" }, T0 + 3000);
  assert.equal(nextDecision(state), T0 + DECISION_MS);
  state = advance(goneAt(state, 1000), T0 + DECISION_MS).state;
  assert.equal(nextDecision(state), T0 + 3000 + DECISION_MS);
});
