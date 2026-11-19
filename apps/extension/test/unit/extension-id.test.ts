import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { test } from "node:test";

// The id of the manifest `key`, computed once with openssl (`openssl dgst -sha256` of the DER key,
// the first 32 hex digits, `tr '0-9a-f' 'a-p'`). The native host and the desktop name this id
// (EXTENSION_ID); a new key needs a change there too.
const EXTENSION_ID = "ipogbahaohkgnnafjleojnlmaedbnlbe";

test("the script prints the id of the manifest key", () => {
  const script = fileURLToPath(new URL("../../scripts/extension-id.mjs", import.meta.url));
  const out = execFileSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(out, `${EXTENSION_ID}\n`);
});
