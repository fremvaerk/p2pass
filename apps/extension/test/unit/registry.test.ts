import assert from "node:assert/strict";
import { test } from "node:test";

import { FrameRegistry } from "../../src/background/registry.ts";

const ownId = "ipogbahaohkgnnafjleojnlmaedbnlbe";
/** The probe window of these tests, in ms. */
const WINDOW = 60;

function sender(tabId: number, frameId: number, documentId: string, origin: string): any {
  return { id: ownId, tab: { id: tabId }, frameId, documentId, origin, url: `${origin}/login` };
}

function ref(tabId: number, frameId: number, documentId: string, origin: string) {
  return { tabId, frameId, documentId, origin, top: frameId === 0 };
}

test("a probe sends Probe to the tab and collects the frames that register in time", async () => {
  const probes: any[] = [];
  const registry = new FrameRegistry(async (tabId, message) => {
    probes.push([tabId, message]);
  }, WINDOW);
  const result = registry.probe(7);
  assert.deepEqual(probes, [[7, { type: "Probe" }]]);
  registry.register(sender(7, 0, "D0", "https://a.example"));
  setTimeout(() => registry.register(sender(7, 3, "D3", "https://b.example")), 5);
  // Another tab does not count.
  registry.register(sender(8, 0, "E0", "https://c.example"));
  // Late: after the window.
  const late = new Promise((resolve) =>
    setTimeout(() => resolve(registry.register(sender(7, 4, "D4", "https://d.example"))), WINDOW + 60),
  );
  const frames = await result;
  assert.deepEqual(frames, [ref(7, 0, "D0", "https://a.example"), ref(7, 3, "D3", "https://b.example")]);
  await late;
  assert.equal(frames.length, 2);
});

test("a second probe starts empty", async () => {
  let answer = true;
  const registry = new FrameRegistry(async (tabId) => {
    if (answer) {
      registry.register(sender(tabId, 0, "D0", "https://a.example"));
    }
  }, WINDOW);
  assert.equal((await registry.probe(7)).length, 1);
  answer = false;
  assert.deepEqual(await registry.probe(7), []);
});

test("a registration before the probe does not count", async () => {
  const registry = new FrameRegistry(async () => {}, WINDOW);
  registry.register(sender(7, 0, "D0", "https://a.example"));
  assert.deepEqual(await registry.probe(7), []);
});

test("forgetDocument removes the frame", async () => {
  const registry = new FrameRegistry(async (tabId) => {
    registry.register(sender(tabId, 0, "D0", "https://a.example"));
    registry.register(sender(tabId, 2, "D2", "https://b.example"));
    registry.forgetDocument("D0");
  }, WINDOW);
  assert.deepEqual(await registry.probe(7), [ref(7, 2, "D2", "https://b.example")]);
});

test("a new document in a frame replaces the old one", async () => {
  const registry = new FrameRegistry(async (tabId) => {
    registry.register(sender(tabId, 2, "OLD", "https://b.example"));
    registry.register(sender(tabId, 2, "NEW", "https://c.example"));
  }, WINDOW);
  assert.deepEqual(await registry.probe(7), [ref(7, 2, "NEW", "https://c.example")]);
});

test("a probe whose message has no receiver finds no frame", async () => {
  const registry = new FrameRegistry(async () => {
    throw new Error("Could not establish connection. Receiving end does not exist.");
  }, WINDOW);
  assert.deepEqual(await registry.probe(7), []);
});

test("a sender without tab id, frame id, document id or origin is not registered", async () => {
  const registry = new FrameRegistry(async () => {
    for (const field of ["tab", "frameId", "documentId", "origin"]) {
      const incomplete = sender(7, 0, "D0", "https://a.example");
      delete incomplete[field];
      registry.register(incomplete);
    }
    registry.register({ ...sender(7, 0, "D0", "https://a.example"), tab: {} });
  }, WINDOW);
  assert.deepEqual(await registry.probe(7), []);
});
