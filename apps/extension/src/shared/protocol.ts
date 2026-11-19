// The messages between the extension and the desktop (design 2026-11-19 §5), with the wire shapes
// of apps/desktop/src/connect/proto.rs. Each frame holds one JSON object with a `type` tag and no
// other field than those below. Ids and tokens are lower-case hex. A password is the lower-case
// hex of its UTF-8 bytes (`toHex` and `fromHex` in hex.ts), never a JSON string.

import { fromHex } from "./hex.ts";

/** The name of the native messaging host (design §4.1). */
export const HOST_NAME = "dk.fremvaerk.p2pass";

/** A vault id: 64 lower-case hex characters (32 bytes). */
export type VaultId = string;
/** An entry id: 32 lower-case hex characters (16 bytes). */
export type EntryId = string;
/** A client id: 32 lower-case hex characters (16 bytes). */
export type ClientId = string;
/** The client token: 64 lower-case hex characters (32 bytes). A secret. */
export type Token = string;
/** A password as the lower-case hex of its UTF-8 bytes (`toHex`). A secret. */
export type HexPassword = string;

/**
 * A message of the extension. Each has a `request_id` that is unique among the open requests of
 * its connection; the answer has the same `request_id`. `Cancel` gets no answer.
 */
export type Request =
  | { type: "Pair"; request_id: number; kind: "Browser"; label: string }
  | { type: "Status"; request_id: number; token: Token }
  | { type: "ListMatching"; request_id: number; token: Token; origin: string }
  | {
      type: "GetCredential";
      request_id: number;
      token: Token;
      vault_id: VaultId;
      entry_id: EntryId;
      origin: string;
    }
  | { type: "PopupSearch"; request_id: number; token: Token; query: string }
  | {
      type: "CheckLogin";
      request_id: number;
      token: Token;
      origin: string;
      username: string;
      password: HexPassword;
      current_password: HexPassword | null;
    }
  | {
      type: "SaveCredential";
      request_id: number;
      token: Token;
      origin: string;
      vault_id: VaultId;
      username: string;
      password: HexPassword;
    }
  | {
      type: "UpdatePassword";
      request_id: number;
      token: Token;
      vault_id: VaultId;
      entry_id: EntryId;
      origin: string;
      username: string;
      password: HexPassword;
    }
  | { type: "OpenEntry"; request_id: number; token: Token; vault_id: VaultId; entry_id: EntryId }
  | { type: "ShowApp"; request_id: number; token?: Token }
  | { type: "Cancel"; request_id: number; target_request_id: number };

/** One vault of a `Status` answer. */
export type VaultRow = { vault_id: VaultId; name: string };

/** A Login of `SearchResults`: names only, never a password or a URL. */
export type Item = {
  vault_id: VaultId;
  vault_name: string;
  entry_id: EntryId;
  title: string;
  username: string;
};

/** A Login of `Matches` and `LoginCheck`, which belong to one origin: `secure` is false for an
 * `http:` origin. */
export type OriginItem = Item & { secure: boolean };

/** The `status` of a `LoginCheck` (design §7.4 step 3). */
export type LoginStatus = "Known" | "New" | "Changed";

/**
 * The desktop's answer to one request. The answer types that a request can get are in the §5
 * table; the desktop also sends `NotFound` (a failed store read, a vault set that changed at
 * each final check), `Refused` (an origin that does not parse), `Busy` (8 open requests) and
 * `Unpaired` (an unknown token) to requests that the table does not list them for.
 */
export type Answer =
  | { type: "Paired"; request_id: number; client_id: ClientId; token: Token }
  | { type: "Denied"; request_id: number }
  | { type: "Busy"; request_id: number }
  | { type: "Locked"; request_id: number }
  | { type: "Unpaired"; request_id: number }
  /** Then the desktop closes the connection. */
  | { type: "ProtocolError"; request_id: number }
  /** While locked: `locked: true` and no vaults. */
  | { type: "Status"; request_id: number; locked: boolean; vaults: VaultRow[] }
  | { type: "Matches"; request_id: number; items: OriginItem[] }
  | { type: "Credential"; request_id: number; username: string; password: HexPassword }
  | { type: "SearchResults"; request_id: number; items: Item[]; truncated: boolean }
  | { type: "LoginCheck"; request_id: number; status: LoginStatus; items: OriginItem[] }
  | { type: "Saved"; request_id: number; entry_id: EntryId }
  | { type: "Updated"; request_id: number }
  | { type: "Refused"; request_id: number }
  | { type: "NotFound"; request_id: number }
  | { type: "Changed"; request_id: number }
  | { type: "Done"; request_id: number };

/** A message of the desktop that answers no request (design §4.2, §5). */
export type Push =
  | { type: "Locked" }
  | { type: "Unlocked" }
  | { type: "AclChanged" }
  | { type: "Unpaired" };

/**
 * The `ProtocolError` for a frame that did not parse: its request id is not known. The desktop
 * closes the connection after it. It is not a push, although it has no `request_id`.
 */
export type FrameError = { type: "ProtocolError" };

/** A message of the desktop: an answer has a `request_id`, a push and a `FrameError` have not. */
export type Inbound = Answer | Push | FrameError;

/** A check of one field value. */
type Check = (value: unknown) => boolean;

/** A check for each field of the message type `M` but `type` and `request_id`. With this type,
 * the compiler sees that the tables below name exactly the fields of each type. */
type Fields<M> = { [K in Exclude<keyof M, "type" | "request_id">]-?: Check };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** `value` is an object with exactly the own keys of `fields`, and each value passes its check. */
function hasFields(value: unknown, fields: Record<string, Check>): value is Record<string, unknown> {
  if (!isRecord(value)) {
    return false;
  }
  const names = Object.keys(fields);
  return (
    Object.keys(value).length === names.length &&
    names.every((name) => Object.hasOwn(value, name) && fields[name](value[name]))
  );
}

const isText: Check = (value) => typeof value === "string";
const isFlag: Check = (value) => typeof value === "boolean";
/** A request id: a JSON number that is a non-negative safe integer (a `u64` on the desktop). */
const isRequestId: Check = (value) =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const isPassword: Check = (value) => typeof value === "string" && fromHex(value) !== null;

/** Exactly `length` lower-case hex characters. */
function isHex(length: number): Check {
  const pattern = new RegExp(`^[0-9a-f]{${length}}$`);
  return (value) => typeof value === "string" && pattern.test(value);
}

const isVaultId = isHex(64);
const isEntryId = isHex(32);
const isClientId = isHex(32);
const isToken = isHex(64);

function listOf(fields: Record<string, Check>): Check {
  return (value) => Array.isArray(value) && value.every((element) => hasFields(element, fields));
}

const LOGIN_STATUSES: Record<LoginStatus, true> = { Known: true, New: true, Changed: true };
const isLoginStatus: Check = (value) =>
  typeof value === "string" && Object.hasOwn(LOGIN_STATUSES, value);

const VAULT_ROW: Fields<VaultRow> = { vault_id: isVaultId, name: isText };
const ITEM: Fields<Item> = {
  vault_id: isVaultId,
  vault_name: isText,
  entry_id: isEntryId,
  title: isText,
  username: isText,
};
const ORIGIN_ITEM: Fields<OriginItem> = { ...ITEM, secure: isFlag };

/** The fields of each answer type, after `type` and `request_id`. */
const ANSWERS: { [T in Answer["type"]]: Fields<Extract<Answer, { type: T }>> } = {
  Paired: { client_id: isClientId, token: isToken },
  Denied: {},
  Busy: {},
  Locked: {},
  Unpaired: {},
  ProtocolError: {},
  Status: { locked: isFlag, vaults: listOf(VAULT_ROW) },
  Matches: { items: listOf(ORIGIN_ITEM) },
  Credential: { username: isText, password: isPassword },
  SearchResults: { items: listOf(ITEM), truncated: isFlag },
  LoginCheck: { status: isLoginStatus, items: listOf(ORIGIN_ITEM) },
  Saved: { entry_id: isEntryId },
  Updated: {},
  Refused: {},
  NotFound: {},
  Changed: {},
  Done: {},
};

/** The types of the messages without a `request_id`; they have no other field. */
const UNADDRESSED: Record<(Push | FrameError)["type"], true> = {
  Locked: true,
  Unlocked: true,
  AclChanged: true,
  Unpaired: true,
  ProtocolError: true,
};

/**
 * The message in `value` (the parsed JSON of one frame); `null` when it is not an answer, a push
 * or a `FrameError` of the desktop: not an object, an unknown type, a missing, unknown or
 * inherited field, a bad id, token or request id, or a password that is not lower-case hex of
 * UTF-8. The parse does not know the request, so it does not check that the answer type fits it.
 */
export function parseInbound(value: unknown): Inbound | null {
  if (!isRecord(value) || typeof value.type !== "string") {
    return null;
  }
  const type = value.type;
  if (!Object.hasOwn(value, "request_id")) {
    return Object.hasOwn(UNADDRESSED, type) && hasFields(value, { type: isText })
      ? (value as Inbound)
      : null;
  }
  if (!Object.hasOwn(ANSWERS, type)) {
    return null;
  }
  const fields: Record<string, Check> = ANSWERS[type as Answer["type"]];
  if (!hasFields(value, { type: isText, request_id: isRequestId, ...fields })) {
    return null;
  }
  // While p2pass is locked the vault names are encrypted: the locked Status has no vaults.
  if (type === "Status" && value.locked === true && (value.vaults as unknown[]).length > 0) {
    return null;
  }
  return value as Inbound;
}
