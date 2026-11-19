// Prints the extension id of the `key` in src/manifest.json, as Chrome computes it: the SHA-256 of
// the DER public key, the first 32 hex digits, each digit 0-f written as a letter a-p.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const manifest = JSON.parse(readFileSync(new URL("../src/manifest.json", import.meta.url), "utf8"));
const der = Buffer.from(manifest.key, "base64");
const digits = createHash("sha256").update(der).digest("hex").slice(0, 32);
const id = [...digits].map((d) => String.fromCharCode(97 + Number.parseInt(d, 16))).join("");
console.log(id);
