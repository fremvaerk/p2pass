import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { test } from "node:test";

// Without `icons` and `action.default_icon` Chrome shows a grey placeholder in the toolbar. Each
// icon the manifest names must be a PNG in src/ (build.mjs copies src/icons to dist/icons) with the
// size of its key.
const src = new URL("../../src/", import.meta.url);
const manifest = JSON.parse(readFileSync(new URL("manifest.json", src), "utf8"));

/** The width and height of a PNG, from its IHDR chunk (bytes 16 to 23, big-endian). */
function pngSize(bytes: Buffer): [number, number] {
  assert.deepEqual([...bytes.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.equal(bytes.toString("latin1", 12, 16), "IHDR");
  return [bytes.readUInt32BE(16), bytes.readUInt32BE(20)];
}

for (const [field, icons] of [
  ["icons", manifest.icons],
  ["action.default_icon", manifest.action?.default_icon],
] as const) {
  test(`the manifest's ${field} names PNG files of their size`, () => {
    assert.ok(icons && Object.keys(icons).length > 0, `${field} is missing`);
    for (const [size, path] of Object.entries(icons as Record<string, string>)) {
      const [width, height] = pngSize(readFileSync(new URL(path, src)));
      assert.deepEqual([width, height], [Number(size), Number(size)], path);
    }
  });
}

test("the toolbar icon has the 16 and 32 pixel sizes", () => {
  assert.deepEqual(Object.keys(manifest.action.default_icon).sort(), ["16", "32"]);
});
