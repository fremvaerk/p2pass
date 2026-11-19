// The mock native messaging host of the end-to-end tests (design 2026-11-19 §5, §10.5). Chrome
// starts it through `mock-host.sh` at each `connectNative` of the extension: one process per
// connection. It speaks Chrome's framing on stdin and stdout (a `u32` length in native byte order,
// then that many bytes of UTF-8 JSON) and answers the §5 messages from the scenario file that
// `P2PASS_MOCK_SCENARIO` names. It reads that file again at each message, so a test can change the
// answers while a connection is open.
//
// The files next to the scenario file (the test's own directory):
// - `log.jsonl`: one line per event of every process (`start`, `in`, `out`, `bad`, `eof`, `quit`,
//   `exit-at-start`), with the frames as they went. Only test values are in it.
// - `control.jsonl`: commands of the test, one per line; a process takes the lines written after
//   its start. `{"push": "<type>"}` sends a push; `{"release": "<type>"}` sends the held answers of
//   that request type (`hold` in the scenario).
// - `quit`: written at a `quitOn` request (the app quit). While it is there, a new process exits at
//   once, as with `"start": "exit"` (p2pass is not running).
//
// It writes nothing but frames to stdout, and it exits when Chrome closes stdin.
import { randomBytes } from "node:crypto";
import { appendFileSync, closeSync, existsSync, openSync, readFileSync, readSync, statSync, writeFileSync, writeSync } from "node:fs";
import { endianness } from "node:os";
import { dirname, join } from "node:path";

const EXTENSION_ORIGIN = "chrome-extension://ipogbahaohkgnnafjleojnlmaedbnlbe/";
/** The longest frame either way, in bytes (design §4.2, §5). */
const MAX_FRAME = 1_048_576;
const CONTROL_POLL_MS = 25;

const SCENARIO = process.env.P2PASS_MOCK_SCENARIO;
if (SCENARIO === undefined || SCENARIO === "") {
  process.exit(2);
}
const DIR = dirname(SCENARIO);
const LOG = join(DIR, "log.jsonl");
const CONTROL = join(DIR, "control.jsonl");
const QUIT = join(DIR, "quit");
const LITTLE_ENDIAN = endianness() === "LE";

function log(event, message) {
  const line = message === undefined ? { pid: process.pid, event } : { pid: process.pid, event, message };
  appendFileSync(LOG, `${JSON.stringify(line)}\n`);
}

function scenario() {
  return JSON.parse(readFileSync(SCENARIO, "utf8"));
}

/** Writes one frame to stdout, all of it, before it returns. */
function send(message) {
  const body = Buffer.from(JSON.stringify(message), "utf8");
  const frame = Buffer.alloc(4 + body.length);
  if (LITTLE_ENDIAN) {
    frame.writeUInt32LE(body.length, 0);
  } else {
    frame.writeUInt32BE(body.length, 0);
  }
  body.copy(frame, 4);
  let written = 0;
  while (written < frame.length) {
    try {
      written += writeSync(1, frame, written);
    } catch (error) {
      if (error.code !== "EAGAIN") {
        throw error;
      }
    }
  }
  log("out", message);
}

// ---- The request shapes of design §5 (apps/desktop/src/connect/proto.rs) ----

const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const utf8 = new TextDecoder("utf-8", { fatal: true });
const isText = (value) => typeof value === "string";
const isToken = (value) => isText(value) && HEX64.test(value);
const isEntryId = (value) => isText(value) && HEX32.test(value);
const isRequestId = (value) => Number.isSafeInteger(value) && value >= 0;

/** The text of a password on the wire: lower-case hex of UTF-8; `null` when it is not that. */
function unhex(value) {
  if (!isText(value) || !/^(?:[0-9a-f]{2})*$/.test(value)) {
    return null;
  }
  try {
    return utf8.decode(Buffer.from(value, "hex"));
  } catch {
    return null;
  }
}

function hex(text) {
  return Buffer.from(text, "utf8").toString("hex");
}

const isPassword = (value) => unhex(value) !== null;
const optional = (check) => Object.assign((value) => value === undefined || check(value), { optional: true });

/** The fields of each request after `type` and `request_id`. */
const REQUESTS = {
  Pair: {
    kind: (value) => value === "Browser",
    label: (value) => isText(value) && Buffer.byteLength(value) >= 1 && Buffer.byteLength(value) <= 64,
  },
  Status: { token: isToken },
  ListMatching: { token: isToken, origin: isText },
  GetCredential: { token: isToken, vault_id: isToken, entry_id: isEntryId, origin: isText },
  PopupSearch: { token: isToken, query: isText },
  CheckLogin: {
    token: isToken,
    origin: isText,
    username: isText,
    password: isPassword,
    current_password: (value) => value === null || isPassword(value),
  },
  SaveCredential: { token: isToken, origin: isText, vault_id: isToken, username: isText, password: isPassword },
  UpdatePassword: {
    token: isToken,
    vault_id: isToken,
    entry_id: isEntryId,
    origin: isText,
    username: isText,
    password: isPassword,
  },
  OpenEntry: { token: isToken, vault_id: isToken, entry_id: isEntryId },
  ShowApp: { token: optional(isToken) },
  Cancel: { target_request_id: isRequestId },
};

/** Why `message` is not a request of design §5; `null` when it is one. */
function problemOf(message) {
  if (typeof message !== "object" || message === null || Array.isArray(message)) {
    return "not an object";
  }
  const fields = REQUESTS[message.type];
  if (!Object.hasOwn(REQUESTS, message.type)) {
    return "unknown type";
  }
  if (!isRequestId(message.request_id)) {
    return "bad request_id";
  }
  for (const key of Object.keys(message)) {
    if (key !== "type" && key !== "request_id" && !Object.hasOwn(fields, key)) {
      return `unknown field ${key}`;
    }
  }
  for (const [key, check] of Object.entries(fields)) {
    if (!Object.hasOwn(message, key) && !check.optional) {
      return `missing field ${key}`;
    }
    if (!check(message[key])) {
      return `bad field ${key}`;
    }
  }
  return null;
}

// ---- The answers (the shapes of src/shared/protocol.ts `Answer`) ----

function vaultName(s, vaultId) {
  return s.vaults.find((vault) => vault.vault_id === vaultId)?.name ?? "";
}

/** The Logins of the scenario whose URLs match `origin` (the tests give exact origins). */
function matching(s, origin) {
  return s.logins.filter((login) => login.origins.includes(origin));
}

function item(s, login) {
  return {
    vault_id: login.vault_id,
    vault_name: vaultName(s, login.vault_id),
    entry_id: login.entry_id,
    title: login.title,
    username: login.username,
  };
}

function originItem(s, login, origin) {
  return { ...item(s, login), secure: origin.startsWith("https:") };
}

function findLogin(s, message) {
  return s.logins.find((login) => login.vault_id === message.vault_id && login.entry_id === message.entry_id);
}

/** The check of design §7.4 step 3 against the matching Logins of the origin. */
function loginCheck(s, message) {
  const candidates = matching(s, message.origin);
  const password = unhex(message.password);
  const current = message.current_password === null ? null : unhex(message.current_password);
  const known = (set) => set.some((login) => login.password === password);
  let status;
  let set = [];
  if (message.username !== "") {
    set = candidates.filter((login) => login.username === message.username);
    status = known(set) ? "Known" : set.length > 0 ? "Changed" : "New";
  } else if (current !== null) {
    set = candidates.filter((login) => login.password === current);
    status = set.length > 0 ? "Changed" : known(candidates) ? "Known" : "New";
  } else {
    status = known(candidates) ? "Known" : "New";
  }
  const items = status === "Changed" ? set.map((login) => originItem(s, login, message.origin)) : [];
  return { status, items };
}

function answerOf(s, message) {
  const answer = (type, fields = {}) => ({ type, request_id: message.request_id, ...fields });
  switch (message.type) {
    case "Pair":
      if (s.locked) {
        return answer("Locked");
      }
      return s.pair === "Denied" ? answer("Denied") : answer("Paired", { client_id: s.clientId, token: s.token });
    case "ShowApp":
      // Works while locked and without a token; a token that is sent and unknown gets `Unpaired`.
      return message.token !== undefined && message.token !== s.token ? answer("Unpaired") : answer("Done");
  }
  if (message.token !== s.token) {
    return answer("Unpaired");
  }
  if (message.type === "Status") {
    return answer("Status", { locked: s.locked, vaults: s.locked ? [] : s.vaults });
  }
  if (s.locked) {
    return answer("Locked");
  }
  switch (message.type) {
    case "ListMatching":
      return answer("Matches", { items: matching(s, message.origin).map((login) => originItem(s, login, message.origin)) });
    case "GetCredential": {
      const login = findLogin(s, message);
      if (login === undefined) {
        return answer("NotFound");
      }
      if (!login.origins.includes(message.origin)) {
        return answer("Refused");
      }
      return answer("Credential", { username: login.username, password: hex(login.password) });
    }
    case "PopupSearch": {
      const query = message.query.toLowerCase();
      const found = s.logins.filter(
        (login) => login.title.toLowerCase().includes(query) || login.username.toLowerCase().includes(query),
      );
      return answer("SearchResults", { items: found.map((login) => item(s, login)), truncated: false });
    }
    case "CheckLogin":
      return answer("LoginCheck", loginCheck(s, message));
    case "SaveCredential":
      return answer("Saved", { entry_id: randomBytes(16).toString("hex") });
    case "UpdatePassword": {
      const login = findLogin(s, message);
      if (login === undefined) {
        return answer("NotFound");
      }
      if (!login.origins.includes(message.origin) || login.username !== message.username) {
        return answer("Refused");
      }
      return answer("Updated");
    }
    case "OpenEntry":
      return findLogin(s, message) === undefined ? answer("NotFound") : answer("Done");
  }
  return answer("ProtocolError");
}

// ---- The connection ----

/** The answers that wait for a `release` of their request type. */
const held = [];
/** The request ids of the requests without an answer yet (a second one is a protocol error). */
const open = new Set();

function answerNow(answer) {
  open.delete(answer.request_id);
  send(answer);
}

/** A frame that is not a request of design §5: `ProtocolError`, then the connection closes, as
 * the desktop does. */
function refuse(problem, message) {
  log("bad", problem);
  const requestId = message?.request_id;
  send(isRequestId(requestId) ? { type: "ProtocolError", request_id: requestId } : { type: "ProtocolError" });
  process.exit(1);
}

function handle(message) {
  log("in", message);
  const problem = problemOf(message);
  if (problem !== null) {
    refuse(problem, message);
    return;
  }
  if (message.type === "Cancel") {
    return;
  }
  if (open.has(message.request_id)) {
    refuse("request_id already open", message);
    return;
  }
  const s = scenario();
  if (s.quitOn === message.type) {
    // The app quits while the request waits: no answer, and it stays gone.
    writeFileSync(QUIT, "");
    log("quit");
    process.exit(1);
  }
  open.add(message.request_id);
  const answer = answerOf(s, message);
  if (s.hold?.includes(message.type)) {
    held.push({ type: message.type, answer });
    return;
  }
  const delay = s.delays?.[message.type] ?? 0;
  if (delay > 0) {
    setTimeout(() => answerNow(answer), delay);
  } else {
    answerNow(answer);
  }
}

function onControl(command) {
  if (typeof command.push === "string") {
    send({ type: command.push });
  } else if (typeof command.release === "string") {
    for (let at = held.length - 1; at >= 0; at--) {
      if (held[at].type === command.release) {
        const [{ answer }] = held.splice(at, 1);
        answerNow(answer);
      }
    }
  }
}

/** The control lines written after `offset` (only whole lines); gives the new offset. */
function readControl(offset) {
  if (!existsSync(CONTROL)) {
    return offset;
  }
  const size = statSync(CONTROL).size;
  if (size <= offset) {
    return offset;
  }
  const bytes = Buffer.alloc(size - offset);
  const fd = openSync(CONTROL, "r");
  try {
    readSync(fd, bytes, 0, bytes.length, offset);
  } finally {
    closeSync(fd);
  }
  const end = bytes.lastIndexOf(0x0a);
  if (end === -1) {
    return offset;
  }
  for (const line of bytes.subarray(0, end).toString("utf8").split("\n")) {
    if (line !== "") {
      onControl(JSON.parse(line));
    }
  }
  return offset + end + 1;
}

const start = scenario();
if (start.start === "exit" || existsSync(QUIT)) {
  log("exit-at-start");
  process.exit(1);
}
if (process.argv[2] !== EXTENSION_ORIGIN) {
  log("bad", "origin argument");
  process.exit(1);
}
let controlOffset = existsSync(CONTROL) ? statSync(CONTROL).size : 0;
setInterval(() => {
  controlOffset = readControl(controlOffset);
}, CONTROL_POLL_MS);
log("start", { args: process.argv.slice(2) });

let input = Buffer.alloc(0);
process.stdin.on("data", (chunk) => {
  input = Buffer.concat([input, chunk]);
  while (input.length >= 4) {
    const length = LITTLE_ENDIAN ? input.readUInt32LE(0) : input.readUInt32BE(0);
    if (length > MAX_FRAME) {
      refuse("oversize frame");
      return;
    }
    if (input.length < 4 + length) {
      return;
    }
    const body = input.subarray(4, 4 + length).toString("utf8");
    input = input.subarray(4 + length);
    let message;
    try {
      message = JSON.parse(body);
    } catch {
      refuse("not JSON");
      return;
    }
    handle(message);
  }
});
process.stdin.on("end", () => {
  log("eof");
  process.exit(0);
});
