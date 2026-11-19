import assert from "node:assert/strict";
import { test } from "node:test";

import { fromHex, toHex } from "../../src/shared/hex.ts";

test("toHex gives the lower-case hex of the UTF-8 bytes", () => {
  assert.equal(toHex(""), "");
  // The value that the desktop's own tests use (apps/desktop/src/connect/proto.rs).
  assert.equal(toHex("pw"), "7077");
  assert.equal(toHex("é\"\\😀"), "c3a9225cf09f9880");
});

test("a text round-trips", () => {
  for (const text of ["", "pw", "é\"\\😀", "a\"b\\c\nd é 😀", "\u{FEFF}starts with a BOM", "\u0000"]) {
    assert.equal(fromHex(toHex(text)), text);
  }
});

test("a leading byte order mark is kept", () => {
  assert.equal(toHex("\u{FEFF}a"), "efbbbf61");
  assert.equal(fromHex("efbbbf61"), "\u{FEFF}a");
});

test("fromHex refuses what is not lower-case hex of UTF-8", () => {
  for (const bad of [
    "ABCD", // upper case
    "7O77", // not a hex digit
    "abc", // odd length
    " 70", // white space
    "ff", // a byte that is never in UTF-8
    "c3", // a two-byte sequence without its second byte
    "c0af", // an overlong form
    "eda080", // a surrogate
  ]) {
    assert.equal(fromHex(bad), null, bad);
  }
});
