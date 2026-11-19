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
function captureAt(state: any = {}, tabId = TAB, at = T0) {
  return onCapture(state, tabId, captured, TOP, at);
}

/** The capturing top frame shows no password field at `T0 + ms`. */
function goneAt(state: any, ms: number, tabId = TAB) {
  return onPageState(state, tabId, { documentId: "D0", top: true }, false, T0 + ms);
}

test("a capture records the sender's origin and document, and a new id each time", () => {
  const state = captureAt();
  const pending = state[String(TAB)];
  assert.equal(pending.tabId, TAB);
  assert.equal(pending.origin, ORIGIN);
  assert.equal(pending.documentId, "D0");
  assert.equal(pending.username, "alice");
  assert.equal(pending.password, "s3cret Pa55");
  assert.equal(pending.currentPassword, null);
  assert.equal(pending.capturedAt, T0);
  assert.equal(pending.sign, "Watching");
  assert.equal(pending.goneSince, null);
  assert.deepEqual(pending.frames, { D0: { top: true, visible: true } });
  assert.equal(pending.decided, false);
  assert.equal(pending.check, "waiting");
  assert.deepEqual(pending.items, []);
  assert.equal(typeof pending.id, "string");
  assert.notEqual(captureAt()[String(TAB)].id, pending.id);
});

test("empty_current_password_is_none", () => {
  const empty = onCapture({}, TAB, { ...captured, current_password: "" }, TOP, T0);
  assert.equal(empty[String(TAB)].currentPassword, null);
  const old = onCapture({}, TAB, { ...captured, current_password: "old" }, TOP, T0);
  assert.equal(old[String(TAB)].currentPassword, "old");
});

test("watching_ignores_visible_field", () => {
  let state = captureAt();
  state = onPageState(state, TAB, { documentId: "D0", top: true }, true, T0 + 1000);
  assert.equal(state[String(TAB)].sign, "Watching");
  assert.equal(state[String(TAB)].goneSince, null);
  const { ready, dropped } = decide(state, T0 + DECISION_MS);
  assert.deepEqual(ready, []);
  assert.deepEqual(dropped, [state[String(TAB)].id]);
});

test("gone_then_decided_ready", () => {
  let state = goneAt(captureAt(), 1000);
  assert.equal(state[String(TAB)].sign, "Gone");
  assert.equal(state[String(TAB)].goneSince, T0 + 1000);
  const id = state[String(TAB)].id;
  // Before the decision time, nothing is decided.
  const early = decide(state, T0 + DECISION_MS - 1);
  assert.deepEqual(early, { state, ready: [], dropped: [] });
  const result = decide(state, T0 + DECISION_MS);
  assert.deepEqual(result.dropped, []);
  assert.deepEqual(result.ready.map((p: any) => p.id), [id]);
  state = result.state;
  assert.equal(state[String(TAB)].decided, true);
  assert.equal(state[String(TAB)].check, "waiting");
  // A second decision changes nothing.
  assert.deepEqual(decide(state, T0 + DECISION_MS + 5000), { state, ready: [], dropped: [] });
});

test("gone_too_late_is_dropped", () => {
  const late = goneAt(captureAt(), 12_500);
  const result = decide(late, T0 + DECISION_MS);
  assert.deepEqual(result.ready, []);
  assert.deepEqual(result.dropped, [late[String(TAB)].id]);
  assert.deepEqual(result.state, {});
  // The settle time ends exactly at the decision: gone at +12 s is in time.
  const edge = goneAt(captureAt(), DECISION_MS - SETTLE_MS);
  assert.equal(decide(edge, T0 + DECISION_MS).ready.length, 1);
});

test("back_drops", () => {
  let state = goneAt(captureAt(), 1000);
  state = onPageState(state, TAB, { documentId: "D0", top: true }, true, T0 + 5000);
  assert.deepEqual(state, {}, "dropped at once");
  assert.equal(shown(state, TAB), undefined);
  const result = advance(state, T0 + DECISION_MS);
  assert.deepEqual(result.ready, []);
  assert.deepEqual(badgeTabs(result.state), []);
});

test("back from another frame or origin also drops", () => {
  let state = goneAt(captureAt(), 1000);
  state = onPageState(state, TAB, { documentId: "F9", top: false }, true, T0 + 2000);
  assert.deepEqual(state, {});
});

test("redirect_to_other_origin_with_password_drops", () => {
  let state = captureAt();
  // The top frame has a new document (another site's login or error form) with a visible field.
  state = onPageState(state, TAB, { documentId: "D1", top: true }, true, T0 + 1000);
  assert.deepEqual(state[String(TAB)].frames, { D1: { top: true, visible: true } });
  assert.equal(state[String(TAB)].sign, "Watching");
  const result = decide(state, T0 + DECISION_MS);
  assert.deepEqual(result.ready, []);
  assert.equal(result.dropped.length, 1);
});

test("a new top document without a password field is gone", () => {
  let state = captureAt();
  state = onPageState(state, TAB, { documentId: "F1", top: false }, true, T0 + 500);
  // The top frame navigates: the frames of its old document are gone with it.
  state = onPageState(state, TAB, { documentId: "D1", top: true }, false, T0 + 1000);
  assert.deepEqual(state[String(TAB)].frames, { D1: { top: true, visible: false } });
  assert.equal(state[String(TAB)].sign, "Gone");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 1);
});

test("iframe_with_password_keeps_watching", () => {
  // The other frame reports first, then the capturing frame reports none.
  let state = captureAt();
  state = onPageState(state, TAB, { documentId: "F1", top: false }, true, T0 + 500);
  state = goneAt(state, 1000);
  assert.equal(state[String(TAB)].sign, "Watching");
  assert.equal(decide(state, T0 + DECISION_MS).ready.length, 0);
  // The capturing frame reports none first: gone, then the other frame's field makes it Back.
  let other = goneAt(captureAt(), 500);
  other = onPageState(other, TAB, { documentId: "F1", top: false }, true, T0 + 1000);
  assert.deepEqual(other, {});
});

test("a report of another tab changes nothing", () => {
  const state = captureAt();
  assert.equal(onPageState(state, OTHER_TAB, { documentId: "E0", top: true }, false, T0 + 1000), state);
});

test("nothing_visible_before_decision", () => {
  let state = goneAt(captureAt(), 1000);
  const before = advance(state, T0 + DECISION_MS - 100);
  assert.equal(shown(before.state, TAB), undefined);
  assert.deepEqual(badgeTabs(before.state), []);
  assert.equal(take(before.state, state[String(TAB)].id).pending, null, "no action before");
  state = advance(state, T0 + DECISION_MS).state;
  assert.equal(shown(state, TAB)?.id, state[String(TAB)].id);
  assert.deepEqual(badgeTabs(state), [TAB]);
});

test("decide_after_worker_restart", () => {
  // The state as it was stored at +2 s; the worker stopped and starts again at +40 s.
  const stored = JSON.parse(JSON.stringify(goneAt(captureAt(), 1000)));
  const onTime = decide(structuredClone(stored), T0 + DECISION_MS);
  const late = advance(stored, T0 + 40_000);
  assert.deepEqual(late.ready, onTime.ready);
  assert.deepEqual(late.state, onTime.state);
  // A report of a visible field that arrives at +40 s comes after the decision: no change.
  const after = onPageState(late.state, TAB, { documentId: "D0", top: true }, true, T0 + 40_000);
  assert.equal(after, late.state);
  // The same for a form that was gone too late.
  const tooLate = JSON.parse(JSON.stringify(goneAt(captureAt(), 13_000)));
  assert.deepEqual(advance(tooLate, T0 + 40_000).state, {});
});

test("expiry_after_ten_minutes", () => {
  const state = advance(goneAt(captureAt(), 1000), T0 + DECISION_MS).state;
  const id = state[String(TAB)].id;
  assert.deepEqual(expire(state, T0 + 9 * 60_000), { state, dropped: [] });
  assert.deepEqual(expire(state, T0 + EXPIRY_MS), { state: {}, dropped: [id] });
  assert.deepEqual(advance(state, T0 + EXPIRY_MS).state, {});
});

test("latest_capture_wins_and_stale_check_ignored", () => {
  const first = captureAt();
  const firstId = first[String(TAB)].id;
  let state = onCapture(first, TAB, { ...captured, password: "newer" }, TOP, T0 + 1000);
  const secondId = state[String(TAB)].id;
  assert.notEqual(secondId, firstId);
  assert.equal(state[String(TAB)].password, "newer");
  assert.equal(Object.keys(state).length, 1);
  state = onPageState(state, TAB, { documentId: "D0", top: true }, false, T0 + 2000);
  state = advance(state, T0 + 1000 + DECISION_MS).state;
  assert.equal(state[String(TAB)].decided, true);
  // The answer to capture 1's check cannot remove capture 2.
  assert.equal(applyCheck(state, firstId, { status: "Known", items: [] }), state);
  const changed = applyCheck(state, secondId, { status: "Changed", items: [item] });
  assert.equal(changed[String(TAB)].check, "changed");
  assert.deepEqual(changed[String(TAB)].items, [item]);
  assert.equal(applyCheck(state, secondId, { status: "New", items: [] })[String(TAB)].check, "new");
  assert.deepEqual(applyCheck(state, secondId, { status: "Known", items: [] }), {});
});

test("a check answer for an undecided pending changes nothing", () => {
  const state = captureAt();
  assert.equal(applyCheck(state, state[String(TAB)].id, { status: "New", items: [] }), state);
});

test("locked_and_port_closed_drop_all", () => {
  let state = goneAt(captureAt(), 1000);
  state = onCapture(state, OTHER_TAB, captured, { ...TOP, documentId: "E0" }, T0);
  assert.equal(Object.keys(state).length, 2);
  assert.deepEqual(onLocked(state), {});
  assert.deepEqual(onPortClosed(state), {});
});

test("tab_closed_drops", () => {
  let state = captureAt();
  state = onCapture(state, OTHER_TAB, captured, { ...TOP, documentId: "E0" }, T0);
  const next = onTabClosed(state, TAB);
  assert.deepEqual(Object.keys(next), [String(OTHER_TAB)]);
  assert.equal(onTabClosed(next, 99), next);
});

test("take gives a decided pending once, with the checks asked for", () => {
  const state = advance(goneAt(captureAt(), 1000), T0 + DECISION_MS).state;
  const id = state[String(TAB)].id;
  assert.equal(take(state, "unknown").pending, null);
  assert.equal(take(state, id, ["new"]).pending, null, "the check still waits");
  const taken = take(state, id);
  assert.equal(taken.pending?.id, id);
  assert.deepEqual(taken.state, {});
  const known = applyCheck(state, id, { status: "New", items: [] });
  assert.equal(take(known, id, ["new"]).pending?.id, id);
});

test("nextDecision is the earliest decision time of an undecided pending", () => {
  assert.equal(nextDecision({}), null);
  let state = captureAt();
  state = onCapture(state, OTHER_TAB, captured, { ...TOP, documentId: "E0" }, T0 + 3000);
  assert.equal(nextDecision(state), T0 + DECISION_MS);
  state = advance(goneAt(state, 1000), T0 + DECISION_MS).state;
  assert.equal(nextDecision(state), T0 + 3000 + DECISION_MS);
});
