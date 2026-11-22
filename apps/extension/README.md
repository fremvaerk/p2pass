# p2pass browser extension

The Chrome extension of p2pass (phase 2a): pairing, fill from the toolbar popup, save and update
on submit, and popup search. It is a thin client: it holds no vault data, only a pairing token in
`chrome.storage.local`, and talks to the desktop app through the native host
(`apps/native-host`). Design: `docs/superpowers/specs/2026-11-19-browser-extension-design.md`.

Needs Chrome 140 or later (`minimum_chrome_version` in `src/manifest.json`). The extension id is
fixed by the manifest `key`: `ipogbahaohkgnnafjleojnlmaedbnlbe` (`node scripts/extension-id.mjs`
prints it). The native host manifest names this id.

## Build and load unpacked

1. Build and install the signed desktop app, so that `p2pass.app` holds the native host and writes
   the host manifest at its first start (`apps/desktop/bundle/make-app.sh`, see
   `docs/testing/desktop-manual.md`). Start p2pass once and unlock it.
2. Install the dependencies: `cd apps/extension && npm ci --ignore-scripts`.
3. Build: `npm run build`. The unpacked extension is in `apps/extension/dist`.
4. In Chrome open `chrome://extensions`, turn on Developer mode, choose "Load unpacked" and
   select `apps/extension/dist`. Check that the ID is `ipogbahaohkgnnafjleojnlmaedbnlbe`.
   Reload the tabs that were open before you load or reload the extension: Chrome does not put
   the content script into them, so they show their Logins as "Not for this site". After a new
   build, use the reload arrow on the extension's card, not "Remove": Remove deletes the pairing
   token.
5. Open the toolbar popup (or press `Command+Shift+L`), choose "Connect", and in p2pass tick the
   vaults the browser may use and press "Allow".

## Tests

- Type check: `npm run typecheck`.
- Unit tests: `npm test`.
- End-to-end tests (Playwright with a mock native host): install the browsers one time with
  `npx playwright install chromium`, then run `npm run e2e`.

`scripts/check.sh` at the repository root runs all of these. The checks that need the signed app and
a real Chrome are in `docs/testing/extension-manual.md`.
