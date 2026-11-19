import assert from "node:assert/strict";
import { test } from "node:test";

import { HOST_NAME, parseInbound } from "../../src/shared/protocol.ts";

const vault = "1a".repeat(32);
const entry = "22".repeat(16);
const client = "33".repeat(16);
const token = "ab".repeat(32);
const item = { vault_id: vault, vault_name: "Work", entry_id: entry, title: "Example", username: "me" };

/** Each answer and push exactly as the desktop serializes it (`answers_and_pushes_serialize_exactly`
 * in apps/desktop/src/connect/proto.rs). */
const fromDesktop: Record<string, unknown>[] = [
  { type: "Paired", request_id: 1, client_id: client, token },
  { type: "Denied", request_id: 1 },
  { type: "Busy", request_id: 1 },
  { type: "Locked", request_id: 1 },
  { type: "Unpaired", request_id: 1 },
  { type: "ProtocolError", request_id: 1 },
  { type: "ProtocolError" },
  { type: "Status", request_id: 1, locked: false, vaults: [{ vault_id: vault, name: "Work" }] },
  { type: "Matches", request_id: 1, items: [{ ...item, secure: false }] },
  { type: "Credential", request_id: 1, username: "me", password: "7077" },
  { type: "SearchResults", request_id: 1, items: [item], truncated: true },
  { type: "LoginCheck", request_id: 1, status: "Changed", items: [{ ...item, secure: true }] },
  { type: "Saved", request_id: 1, entry_id: entry },
  { type: "Updated", request_id: 1 },
  { type: "Refused", request_id: 1 },
  { type: "NotFound", request_id: 1 },
  { type: "Changed", request_id: 1 },
  { type: "Done", request_id: 1 },
  { type: "Locked" },
  { type: "Unlocked" },
  { type: "AclChanged" },
  { type: "Unpaired" },
];

test("the host name", () => {
  assert.equal(HOST_NAME, "dk.fremvaerk.p2pass");
});

test("every answer and push of the desktop parses", () => {
  for (const message of fromDesktop) {
    assert.deepEqual(parseInbound(message), message, JSON.stringify(message));
  }
});

test("Locked is a push without a request id and an answer with one", () => {
  const push = parseInbound({ type: "Locked" });
  assert.ok(push !== null && !("request_id" in push));
  const answer = parseInbound({ type: "Locked", request_id: 3 });
  assert.ok(answer !== null && "request_id" in answer && answer.request_id === 3);
});

test("the answers that the desktop also sends parse", () => {
  // NotFound to Status, Refused to ListMatching, CheckLogin and SaveCredential: the parse does
  // not know the request, so these are the plain shapes.
  for (const type of ["NotFound", "Refused", "Busy", "Unpaired"]) {
    assert.notEqual(parseInbound({ type, request_id: 9 }), null, type);
  }
  // A ProtocolError for a frame that did not parse has no request id.
  assert.notEqual(parseInbound({ type: "ProtocolError" }), null);
  // Status after a vault left the set: any count of vaults; the locked answer has none.
  for (const vaults of [[], [{ vault_id: vault, name: "A" }], [
    { vault_id: vault, name: "A" },
    { vault_id: "2b".repeat(32), name: "B" },
  ]]) {
    assert.notEqual(parseInbound({ type: "Status", request_id: 2, locked: false, vaults }), null);
  }
  assert.notEqual(parseInbound({ type: "Status", request_id: 2, locked: true, vaults: [] }), null);
  // Empty texts and lists.
  assert.notEqual(parseInbound({ type: "Credential", request_id: 4, username: "", password: "" }), null);
  assert.notEqual(parseInbound({ type: "Matches", request_id: 4, items: [] }), null);
  assert.notEqual(parseInbound({ type: "LoginCheck", request_id: 4, status: "New", items: [] }), null);
  assert.notEqual(parseInbound({ type: "LoginCheck", request_id: 4, status: "Known", items: [] }), null);
});

test("parseInbound refuses what is not a message of the desktop", () => {
  const refused: unknown[] = [
    // Not an object.
    null,
    undefined,
    3,
    "Locked",
    true,
    [],
    ["Locked"],
    ["Done", 1],
    // No type, a type that is not a string, an unknown type, a request type.
    { request_id: 1 },
    { type: 7, request_id: 1 },
    { type: "Nope", request_id: 1 },
    { type: "Nope" },
    { type: "locked" },
    { type: "toString", request_id: 1 },
    { type: "__proto__", request_id: 1 },
    { type: "GetCredential", request_id: 1, token, vault_id: vault, entry_id: entry, origin: "https://a.example" },
    // An unknown field.
    { type: "Locked", extra: 1 },
    { type: "Done", request_id: 1, extra: 1 },
    { ...fromDesktop[9], extra: null },
    // A push type with a request id, an answer type without one.
    { type: "Unlocked", request_id: 1 },
    { type: "AclChanged", request_id: 1 },
    { type: "Denied" },
    { type: "Done" },
    { type: "Status", locked: true, vaults: [] },
    // A request id that is not a non-negative safe integer.
    { type: "Done", request_id: -1 },
    { type: "Done", request_id: 1.5 },
    { type: "Done", request_id: "1" },
    { type: "Done", request_id: 2 ** 53 },
    { type: "Done", request_id: null },
    { type: "ProtocolError", request_id: null },
    // A Credential without a password, or with one that is not lower-case hex of UTF-8.
    { type: "Credential", request_id: 1, username: "me" },
    { type: "Credential", request_id: 1, username: "me", password: "pw" },
    { type: "Credential", request_id: 1, username: "me", password: "ABCD" },
    { type: "Credential", request_id: 1, username: "me", password: "abc" },
    { type: "Credential", request_id: 1, username: "me", password: "ff" },
    { type: "Credential", request_id: 1, username: "me", password: 7077 },
    { type: "Credential", request_id: 1, password: "7077" },
    { type: "Credential", request_id: 1, username: null, password: "7077" },
    // Ids and tokens of the wrong form.
    { type: "Paired", request_id: 1, client_id: client, token: token.slice(2) },
    { type: "Paired", request_id: 1, client_id: client, token: token.toUpperCase() },
    { type: "Paired", request_id: 1, client_id: token, token },
    { type: "Paired", request_id: 1, token },
    { type: "Saved", request_id: 1, entry_id: vault },
    { type: "Saved", request_id: 1, entry_id: "AB".repeat(16) },
    { type: "Saved", request_id: 1, entry_id: "zz".repeat(16) },
    { type: "Status", request_id: 1, locked: false, vaults: [{ vault_id: entry, name: "A" }] },
    { type: "Status", request_id: 1, locked: false, vaults: [{ vault_id: vault }] },
    { type: "Status", request_id: 1, locked: false, vaults: [{ vault_id: vault, name: "A", x: 1 }] },
    // Status: no locked flag, no list, or vaults while locked.
    { type: "Status", request_id: 1, vaults: [] },
    { type: "Status", request_id: 1, locked: "false", vaults: [] },
    { type: "Status", request_id: 1, locked: false, vaults: {} },
    { type: "Status", request_id: 1, locked: true, vaults: [{ vault_id: vault, name: "A" }] },
    // Items: `secure` on the items of one origin only, and no other field.
    { type: "Matches", request_id: 1, items: [item] },
    { type: "Matches", request_id: 1, items: [{ ...item, secure: "yes" }] },
    { type: "Matches", request_id: 1, items: [{ ...item, secure: true, password: "7077" }] },
    { type: "Matches", request_id: 1, items: [null] },
    { type: "Matches", request_id: 1, items: item },
    { type: "Matches", request_id: 1 },
    { type: "LoginCheck", request_id: 1, status: "Changed", items: [item] },
    { type: "SearchResults", request_id: 1, items: [{ ...item, secure: true }], truncated: false },
    { type: "SearchResults", request_id: 1, items: [{ ...item, title: 1 }], truncated: false },
    { type: "SearchResults", request_id: 1, items: [item] },
    { type: "SearchResults", request_id: 1, items: [item], truncated: 0 },
    // LoginCheck: a status outside Known, New, Changed.
    { type: "LoginCheck", request_id: 1, status: "Unknown", items: [] },
    { type: "LoginCheck", request_id: 1, status: "known", items: [] },
    { type: "LoginCheck", request_id: 1, items: [] },
  ];
  for (const value of refused) {
    assert.equal(parseInbound(value), null, JSON.stringify(value));
  }
});

test("a key that is inherited, not own, does not count", () => {
  const inherited = Object.create({ request_id: 1 }) as Record<string, unknown>;
  inherited.type = "Done";
  assert.equal(parseInbound(inherited), null);
});
