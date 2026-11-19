// A password on the wire is the lower-case hex of its UTF-8 bytes, never a JSON string (design
// 2026-11-19 §5): the desktop's JSON parser would copy a string with escapes into a buffer that
// it does not zeroize, and a hex string has no escapes.

const encoder = new TextEncoder();
// `fatal`: a byte sequence that is not UTF-8 is an error, not U+FFFD. `ignoreBOM`: a leading
// U+FEFF is part of the text, not a byte order mark to drop.
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const LOWER_HEX = /^(?:[0-9a-f]{2})*$/;

/** The lower-case hex of the UTF-8 bytes of `text`. */
export function toHex(text: string): string {
  let hex = "";
  for (const byte of encoder.encode(text)) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}

/** The text of `hex`; `null` when `hex` is not lower-case hex of UTF-8 bytes. */
export function fromHex(hex: string): string | null {
  if (!LOWER_HEX.test(hex)) {
    return null;
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  try {
    return decoder.decode(bytes);
  } catch {
    return null;
  }
}
