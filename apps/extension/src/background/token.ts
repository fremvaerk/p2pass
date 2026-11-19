// The pairing token and the client id in `chrome.storage.local` (design 2026-11-19 §7.1, §9).
// Before any read or write of them, the access level of the area is set to trusted contexts, so
// that content scripts cannot read the token. If Chrome refuses that, no token is read or
// written. Chrome accepts `setAccessLevel` for the `local` area from Chrome 140 (before, only for
// `session`): this sets the manifest's `minimum_chrome_version`.

import type { ClientId, Token } from "../shared/protocol.ts";

const TOKEN = "token";
const CLIENT_ID = "client_id";
const TOKEN_FORM = /^[0-9a-f]{64}$/;

/** The `setAccessLevel` call of each area object: one per service worker start (and one for the
 * fake `chrome` of each unit test). */
const limited = new WeakMap<object, Promise<void>>();

/** Limits `chrome.storage.local` to trusted contexts. Every function below waits for it; the
 * service worker also calls it at its start. */
export function initTokenStorage(): Promise<void> {
  const area = chrome.storage.local;
  let done = limited.get(area);
  if (done === undefined) {
    try {
      done = area.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
    } catch (error) {
      done = Promise.reject(error);
    }
    limited.set(area, done);
  }
  return done;
}

/** The stored token; `null` when there is none (or it is not a token). */
export async function getToken(): Promise<Token | null> {
  await initTokenStorage();
  const items = await chrome.storage.local.get(TOKEN);
  const token = items[TOKEN];
  return typeof token === "string" && TOKEN_FORM.test(token) ? token : null;
}

export async function setToken(token: Token, clientId: ClientId): Promise<void> {
  await initTokenStorage();
  await chrome.storage.local.set({ [TOKEN]: token, [CLIENT_ID]: clientId });
}

export async function clearToken(): Promise<void> {
  await initTokenStorage();
  await chrome.storage.local.remove([TOKEN, CLIENT_ID]);
}
