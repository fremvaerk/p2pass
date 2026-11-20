import assert from "node:assert/strict";
import { test } from "node:test";

import { HostPort, PortError } from "../../src/background/port.ts";
import { fakeConnect } from "./fakes.ts";

const token = "ab".repeat(32);
const client = "33".repeat(16);

function isReason(reason: string) {
  return (error: unknown) => error instanceof PortError && error.reason === reason;
}

test("request ids are unique among the open requests", () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  for (let i = 0; i < 5; i++) {
    port.request({ type: "Status", token }).catch(() => {});
  }
  const ids = ports[0].sent.map((message) => message.request_id);
  assert.equal(ids.length, 5);
  assert.equal(new Set(ids).size, 5);
  assert.ok(ids.every((id) => Number.isSafeInteger(id) && id >= 0));
  assert.deepEqual(ports[0].sent[0], { type: "Status", token, request_id: ids[0] });
  port.close();
});

test("an answer goes to its request", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const status = port.request({ type: "Status", token });
  const show = port.request({ type: "ShowApp" });
  const [first, second] = ports[0].sent;
  ports[0].receive({ type: "Done", request_id: second.request_id });
  ports[0].receive({ type: "Status", request_id: first.request_id, locked: false, vaults: [] });
  assert.deepEqual(await show, { type: "Done", request_id: second.request_id });
  assert.deepEqual(await status, { type: "Status", request_id: first.request_id, locked: false, vaults: [] });
});

test("a close by the other end rejects every open request with Disconnected", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const a = port.request({ type: "Status", token });
  const b = port.request({ type: "ShowApp" });
  ports[0].drop();
  await assert.rejects(a, isReason("Disconnected"));
  await assert.rejects(b, isReason("Disconnected"));
  assert.equal(port.isOpen, false);
});

test("close() disconnects the port and rejects every open request with Disconnected", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const a = port.request({ type: "Status", token });
  port.close();
  await assert.rejects(a, isReason("Disconnected"));
  assert.equal(ports[0].disconnected, true);
  assert.equal(port.isOpen, false);
});

test("an answer after a Locked, AclChanged or Unpaired push is dropped as Stale", async () => {
  for (const push of ["Locked", "AclChanged", "Unpaired"]) {
    const { ports, connect } = fakeConnect();
    const port = new HostPort(connect);
    const origin = "https://a.example";
    const before = port.request({ type: "ListMatching", token, origin });
    const id = ports[0].sent[0].request_id;
    ports[0].receive({ type: push });
    const after = port.request({ type: "ListMatching", token, origin });
    const afterId = ports[0].sent[1].request_id;
    ports[0].receive({ type: "Matches", request_id: id, items: [] });
    ports[0].receive({ type: "Matches", request_id: afterId, items: [] });
    await assert.rejects(before, isReason("Stale"), push);
    assert.deepEqual(await after, { type: "Matches", request_id: afterId, items: [] }, push);
  }
});

test("an Unlocked push does not make an answer stale", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const show = port.request({ type: "ShowApp" });
  ports[0].receive({ type: "Unlocked" });
  ports[0].receive({ type: "Done", request_id: ports[0].sent[0].request_id });
  assert.equal((await show).type, "Done");
});

test("a Pair answer is kept after an epoch change", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const pair = port.request({ type: "Pair", kind: "Browser", label: "Chrome" });
  ports[0].receive({ type: "Locked" });
  ports[0].receive({ type: "Unlocked" });
  ports[0].receive({ type: "AclChanged" });
  const answer = { type: "Paired", request_id: ports[0].sent[0].request_id, client_id: client, token };
  ports[0].receive(answer);
  assert.deepEqual(await pair, answer);
});

test("a push without a request id goes to onPush", () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const pushes: string[] = [];
  port.onPush((push) => pushes.push(push.type));
  port.request({ type: "ShowApp" }).catch(() => {});
  for (const type of ["Locked", "Unlocked", "AclChanged", "Unpaired"]) {
    ports[0].receive({ type });
  }
  // An answer is not a push, and neither is an answer to a request that is not open.
  ports[0].receive({ type: "Done", request_id: 999 });
  ports[0].receive({ type: "Done", request_id: ports[0].sent[0].request_id });
  assert.deepEqual(pushes, ["Locked", "Unlocked", "AclChanged", "Unpaired"]);
});

test("a ProtocolError without a request id is not a push and closes the port", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const pushes: string[] = [];
  port.onPush((push) => pushes.push(push.type));
  const status = port.request({ type: "Status", token });
  ports[0].receive({ type: "ProtocolError" });
  await assert.rejects(status, isReason("Disconnected"));
  assert.deepEqual(pushes, []);
  assert.equal(port.isOpen, false);
  assert.equal(ports[0].disconnected, true);
});

test("a ProtocolError answer goes to its request, then the port closes", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const pair = port.request({ type: "Pair", kind: "Browser", label: "Chrome" });
  const other = port.request({ type: "ShowApp" });
  ports[0].receive({ type: "ProtocolError", request_id: ports[0].sent[0].request_id });
  assert.equal((await pair).type, "ProtocolError");
  await assert.rejects(other, isReason("Disconnected"));
  assert.equal(port.isOpen, false);
});

test("a frame that does not parse closes the port", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const status = port.request({ type: "Status", token });
  ports[0].receive({ type: "Status", request_id: ports[0].sent[0].request_id, locked: false });
  await assert.rejects(status, isReason("Disconnected"));
  assert.equal(ports[0].disconnected, true);
});

test("the port opens only on the first request after a close", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  assert.equal(ports.length, 0);
  assert.equal(port.isOpen, false);
  assert.equal(port.locked, null);
  assert.equal(ports.length, 0, "isOpen and locked do not open the port");
  port.request({ type: "ShowApp" }).catch(() => {});
  port.request({ type: "ShowApp" }).catch(() => {});
  assert.equal(ports.length, 1);
  assert.equal(port.isOpen, true);
  ports[0].drop();
  assert.equal(port.isOpen, false);
  assert.equal(ports.length, 1);
  const show = port.request({ type: "ShowApp" });
  assert.equal(ports.length, 2);
  // Frames of the old port do not count any more.
  const id = ports[1].sent[0].request_id;
  ports[0].receive({ type: "Done", request_id: id });
  ports[0].receive({ type: "Locked" });
  for (const fn of ports[0].disconnectFns) {
    fn(ports[0]);
  }
  assert.equal(port.isOpen, true);
  assert.equal(port.locked, null);
  ports[1].receive({ type: "Done", request_id: id });
  assert.equal((await show).type, "Done");
});

test("a request on a port that throws at the post rejects with Disconnected", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  port.request({ type: "ShowApp" }).catch(() => {});
  ports[0].disconnected = true;
  await assert.rejects(port.request({ type: "ShowApp" }), isReason("Disconnected"));
  assert.equal(port.isOpen, false);
});

test("a connect that throws rejects with Disconnected", async () => {
  const port = new HostPort(() => {
    throw new Error("no host");
  });
  await assert.rejects(port.request({ type: "ShowApp" }), isReason("Disconnected"));
  assert.equal(port.isOpen, false);
});

test("the epoch grows on Locked, AclChanged, Unpaired and a close, not on Unlocked", () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  port.request({ type: "ShowApp" }).catch(() => {});
  let epoch = port.epoch;
  for (const [type, step] of [["Locked", 1], ["Unlocked", 0], ["AclChanged", 1], ["Unpaired", 1]] as const) {
    ports[0].receive({ type });
    assert.equal(port.epoch, epoch + step, type);
    epoch = port.epoch;
  }
  ports[0].drop();
  assert.equal(port.epoch, epoch + 1, "close");
});

test("locked follows Status, a Locked answer and the pushes, and is null after a close", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const status = port.request({ type: "Status", token });
  assert.equal(port.locked, null);
  ports[0].receive({ type: "Status", request_id: ports[0].sent[0].request_id, locked: true, vaults: [] });
  await status;
  assert.equal(port.locked, true);
  ports[0].receive({ type: "Unlocked" });
  assert.equal(port.locked, false);
  ports[0].receive({ type: "Locked" });
  assert.equal(port.locked, true);
  ports[0].receive({ type: "Unlocked" });
  const pair = port.request({ type: "Pair", kind: "Browser", label: "Chrome" });
  ports[0].receive({ type: "Locked", request_id: ports[0].sent[1].request_id });
  await pair;
  assert.equal(port.locked, true);
  port.close();
  assert.equal(port.locked, null);
});

test("a stale Status answer does not change locked", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const status = port.request({ type: "Status", token });
  ports[0].receive({ type: "Locked" });
  ports[0].receive({ type: "Status", request_id: ports[0].sent[0].request_id, locked: false, vaults: [] });
  await assert.rejects(status, isReason("Stale"));
  assert.equal(port.locked, true);
});

test("an answer of a request sent before an Unlocked push does not set locked again", async () => {
  const { ports, connect } = fakeConnect();
  const port = new HostPort(connect);
  const first = port.request({ type: "Status", token });
  ports[0].receive({ type: "Status", request_id: ports[0].sent[0].request_id, locked: true, vaults: [] });
  await first;
  assert.equal(port.locked, true);
  // Three requests go out while p2pass is locked; the desktop answers them after its push.
  const status = port.request({ type: "Status", token });
  const list = port.request({ type: "ListMatching", token, origin: "https://a.example" });
  const pair = port.request({ type: "Pair", kind: "Browser", label: "Chrome" });
  const [, statusFrame, listFrame, pairFrame] = ports[0].sent;
  ports[0].receive({ type: "Unlocked" });
  assert.equal(port.locked, false);
  ports[0].receive({ type: "Status", request_id: statusFrame.request_id, locked: true, vaults: [] });
  ports[0].receive({ type: "Locked", request_id: listFrame.request_id });
  ports[0].receive({ type: "Locked", request_id: pairFrame.request_id });
  // The answers still go to their requests (an Unlocked push makes none stale).
  assert.equal((await status).type, "Status");
  assert.equal((await list).type, "Locked");
  assert.equal((await pair).type, "Locked");
  assert.equal(port.locked, false, "the newer push wins");
  // A request sent after the push sets it again.
  const later = port.request({ type: "Status", token });
  ports[0].receive({ type: "Status", request_id: ports[0].sent[4].request_id, locked: true, vaults: [] });
  await later;
  assert.equal(port.locked, true);
  port.close();
});

test("a request whose frame would pass 1 MiB is refused without a send, and the port stays open", async () => {
  // The JSON of a request with request id 1 and an empty query, then a query that fills it to the
  // limit exactly.
  const empty = JSON.stringify({ type: "PopupSearch", token, query: "", request_id: 1 }).length;
  const fits = "q".repeat(1_048_576 - empty);
  const atLimit = fakeConnect();
  new HostPort(atLimit.connect).request({ type: "PopupSearch", token, query: fits }).catch(() => {});
  assert.equal(atLimit.ports[0].sent.length, 1, "a frame of 1,048,576 bytes is sent");

  // One byte more: refused before the port opens.
  const over = fakeConnect();
  const port = new HostPort(over.connect);
  const first = port.request({ type: "PopupSearch", token, query: `${fits}q` });
  first.catch(() => {});
  assert.equal(over.ports.length, 0, "no port opened");
  await assert.rejects(first, isReason("TooLarge"));
  // On an open port: refused, nothing sent, the port and its other requests stay.
  const status = port.request({ type: "Status", token });
  const wide = port.request({ type: "PopupSearch", token, query: "é".repeat(600_000) });
  wide.catch(() => {});
  assert.equal(over.ports[0].sent.length, 1);
  await assert.rejects(wide, isReason("TooLarge"));
  assert.equal(port.isOpen, true);
  over.ports[0].receive({ type: "Status", request_id: over.ports[0].sent[0].request_id, locked: false, vaults: [] });
  assert.equal((await status).type, "Status");
});

test("every close tells the close listeners once", () => {
  for (const close of ["local", "other end", "frame that does not parse", "ProtocolError"]) {
    const { ports, connect } = fakeConnect();
    const port = new HostPort(connect);
    let closes = 0;
    port.onClose(() => {
      closes += 1;
    });
    port.request({ type: "Status", token }).catch(() => {});
    if (close === "local") {
      port.close();
    } else if (close === "other end") {
      ports[0].drop();
    } else if (close === "frame that does not parse") {
      ports[0].receive({ type: "NotAMessage" });
    } else {
      ports[0].receive({ type: "ProtocolError" });
    }
    port.close();
    assert.equal(closes, 1, close);
  }
});
