# Browser extension: manual checks

Checks of the Chrome extension (`apps/extension`, phase 2a) with the signed app that the automated
tests cannot do. The e2e suite (`npm run e2e` in `apps/extension`) uses a mock native host and a
Playwright Chromium, so it cannot see the real host manifest, the real signed bundle, the real
Chrome profile, a real site or the app in front of Chrome. Design:
`docs/superpowers/specs/2026-11-19-browser-extension-design.md` §10.6. Execution notes:
`docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`.

Record each run on the check's Result table: date, build (commit and how it was built), the result
(pass, or fail with what you saw) and the evidence (a note, or the output).

## Before the run

- **The renewed profile.** The free Personal Team profile lasts 7 days; the old one expired on
  2026-11-14. Renew it in Xcode first, or `apps/desktop/bundle/make-app.sh --sign` stops with "the
  provisioning profile expired".
- **The signed build.** `apps/desktop/bundle/make-app.sh --sign … --profile …`, installed to
  `~/Applications/p2pass.app` (run `pgrep -x p2pass-desktop` first; quit the app if it runs). The
  bundle holds `Contents/MacOS/p2pass-native-host`.
- **A backup of the database.** The first start of the new build migrates the database to schema
  version 2, and this is one way (an older build refuses it). With p2pass quit, copy
  `~/Library/Application Support/p2pass/p2pass.sqlite3` and `p2pass.sqlite3-wal` (if it exists)
  to `p2pass.sqlite3.backup-2026-11-<day>` and `p2pass.sqlite3-wal.backup-2026-11-<day>` next to
  them. Do this before X1.
- **Chrome 140 or later** (the manifest says `minimum_chrome_version` `"140"`). The extension id
  is `ipogbahaohkgnnafjleojnlmaedbnlbe` (`EXTENSION_ID`).
- Build the extension: `cd apps/extension && npm ci --ignore-scripts && npm run build`; the folder
  to load is `apps/extension/dist`.

Order: X1 to X12 in this order (X3 pairs; the later checks need the pairing). X13 and later are the
checks the e2e suite could not automate.

## Checks X1–X12

### X1 — the host manifest is written

Start `~/Applications/p2pass.app` for the first time (Chrome may be closed or open).

Expected: the file `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/dk.fremvaerk.p2pass.json`
exists, has `"type": "stdio"`, `allowed_origins` = `["chrome-extension://ipogbahaohkgnnafjleojnlmaedbnlbe/"]`
and a `path` that is the absolute path of `~/Applications/p2pass.app/Contents/MacOS/p2pass-native-host`
(that file exists and is executable).

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X2 — load unpacked; the id is EXTENSION_ID

In `chrome://extensions` turn on Developer mode, choose "Load unpacked" and select
`apps/extension/dist`.

Expected: the extension "p2pass" loads with no error, and its ID is
`ipogbahaohkgnnafjleojnlmaedbnlbe`. The extension card and the toolbar show the p2pass mark (two
white rings on a teal square), not a grey placeholder; pin the extension in the puzzle menu to see
it in the toolbar. The toolbar icon opens the popup, which shows "Connect this browser to p2pass"
with the name "Chrome".

At each load or reload the extension puts its content script into the http and https tabs that are
open (design §9, amended 2026-11-22), so these tabs need no reload. Check it once after the pairing
(X3): with a login page of a saved Login open, reload the extension with the reload arrow on its
card and do not reload the tab. Expected: the popup on that tab lists the Login (not "Not for this
site"), and a click fills it. After a new build, reload the extension with the reload arrow on its
card, not with "Remove": Remove deletes the pairing token, so the browser must pair again.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X3 — pairing with one vault

Unlock p2pass. In the popup press "Connect".

Expected: the p2pass window comes in front of Chrome with the dialog "Connect Chrome?" and the
text "Chrome (Chrome) wants to connect to p2pass.". "Vaults this browser can use" lists every vault
and none is ticked. Chrome closes the toolbar popup when p2pass takes the focus. Tick one vault and
press "Allow". Then return to Chrome and open the popup again: it shows the search (and the
accounts of the current site). Settings, Connected apps shows the browser with that one vault
ticked.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X4 — fill on a real https site

Open the login page of a site for which a Login in the ticked vault has the site's URL. Open the
popup (click, or `Command+Shift+L`).

Expected: the popup lists the account under the site's name, with no "Not secure (http)". A click
(or arrow keys and Enter) fills the username and the password and the popup closes. The page does
not submit. The page's own sign-in works after the user presses its button.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X5 — fill on a site with the login in an iframe

Open a site that shows its login in a cross-origin iframe (the user picks one).

Expected: the popup lists the accounts of the iframe's origin under the iframe's site name. The
fill goes into the iframe and nowhere else.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X6 — fill on an http: LAN site

Open a LAN site on `http:` (for example Home Assistant) for which a Login has an `http://` URL.

Expected: the popup lists the account with "Not secure (http)". The fill works. A Login whose URL
is `https://` for the same host is not listed on the `http:` page.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X7 — save a new login after a working login

On a site with no Login, sign in with a working username and password (press the site's button).

Expected: for about 15 s there is no badge. Then, after the page has left the login form, the
toolbar icon shows the badge "1". The popup shows "Save login for *site*?" with the username
(editable), the vault list and "Save" and "Not now". "Save" writes a Login (title = the host) that
shows in the p2pass window in the chosen vault.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X8 — update a changed password; the previous password in the desktop

On a site with a Login, change the password in the site's change-password form, or sign in with a
new password for the same username, and let the site accept it.

Expected: after about 15 s the badge shows and the popup shows "Update password for *username*?"
with the vault and the stored username. "Update" changes the password. In the p2pass window, the
Login's detail has a row "Previous password" under the password: hidden, with Show and Copy, and
the line "Changed *time*". The old password shows after "Show".

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X9 — a failed login gives no question

On a site with a Login, type a wrong password and press the site's button. Wait 30 s.

Expected: the form shows again, the toolbar icon has no badge, and the popup shows no Save or
Update question.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X10 — locked p2pass: Unlock p2pass brings the app to the front

Lock p2pass (Lock in the toolbar). Open the popup.

Expected: the popup shows "p2pass is locked" and "Unlock p2pass". The button brings the p2pass
window with the lock screen in front of Chrome, and Chrome closes the toolbar popup. Unlock p2pass,
return to Chrome and open the popup again: it shows the search and the accounts of the site. (The
refresh of a popup that stays open at an unlock is covered by the e2e suite. Also check that the
pairing dialog came in front of Chrome in X3.)

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X11 — p2pass quit, then the popup starts it and Chrome stays in front

Quit p2pass (Cmd+Q; `pgrep -x p2pass-desktop` shows nothing). Open the popup.

Expected: the host starts p2pass, which shows its lock screen, and Chrome stays in front (the
launch has no activation). If the start takes longer than 10 s the popup shows "p2pass is not
running. Start p2pass, then open this popup again."; start the app and open the popup again.
Record whether p2pass takes the focus at the launch (whether the popup closes and the p2pass
window comes in front of Chrome): the design expects that it does not.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X12 — remove the browser in Settings; the popup shows the pairing state

Unlock p2pass. In Settings, Connected apps choose "Remove…" for the browser and confirm.

Expected: the confirmation reads "Remove Chrome (*label*)? It must connect again before it can
fill." After the removal the open or the next popup shows "Connect this browser to p2pass", and
the stored token is gone (the popup does not list accounts).

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

## Checks X13 and later: what the e2e suite could not automate

These come from the real-Chrome check list of Task 16 and the carried notes of the execution
(`docs/superpowers/plans/2026-11-19-browser-extension-execution-notes.md`). Run them after X12 (X14
to X16 need a paired browser, so pair again if X12 removed it).

### X13 — the signed bundle passes codesign with the host inside

In a terminal: `codesign --verify --strict --deep --verbose=2 ~/Applications/p2pass.app` and
`codesign --verify --strict ~/Applications/p2pass.app/Contents/MacOS/p2pass-native-host`.

Expected: both exit 0 ("valid on disk", "satisfies its Designated Requirement"). The host has the
app's identity. (The signed path of `make-app.sh --sign` with the host inside was not run in the
tests.)

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X14 — the 10-minute expiry of a pending save

Do a working login on a site with no Login (as in X7), but do not open the popup. Wait 11 minutes
(the badge shows after about 15 s). Open the popup.

Expected: the popup shows no Save question: the pending save expired at 10 minutes (the
`chrome.alarms` alarm `pending-expiry`), and its password is gone from `chrome.storage.session`.
To see the stored state, open `chrome://extensions`, p2pass, "Inspect views: service worker", and
in its Console run `Object.keys((await chrome.storage.session.get("pending")).pending?.pending ?? {})`:
it lists the tab ids that have a pending save (not their values), and the tab of this check is not
in it. A new login starts a new pending save.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X15 — the real toolbar popup: Save and Update

Do X7 and X8 again with the real toolbar popup (not a popup page in a tab): press Save, then on a
changed password press Update.

Expected: the toolbar popup closes after each action, the Login is written or its password
changes, and the badge is gone.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X16 — the stop of the service worker

Restart Chrome and do not open the popup (an open native port keeps the worker alive). In a second
window open `chrome://serviceworker-internals` and find the entry whose scope is
`chrome-extension://ipogbahaohkgnnafjleojnlmaedbnlbe/`. Do each login within about 20 s after its
login page loaded: the worker stops after about 30 s with no event, and a capture whose page goes
to the next page while Chrome starts the worker again is lost (see the execution notes, final
review).

1. The idle stop. Do a working login (X7). Then do not touch Chrome until
   `serviceworker-internals` shows the worker's running status as stopped. Open the popup.
   Expected: the pending save is still there and the Save question shows (the decision runs from
   the stored times).
2. A stop inside the 15 s window. Do a working login on another site with no Login and record the
   time of the submit. Within 15 s after the submit, press "Stop" on the worker's entry in
   `serviceworker-internals` and record that time; the entry shows the worker stopped. Wait until
   at least 20 s after the submit, then open the popup.
   Expected: the Save question shows: the decision of the stopped worker holds, because the next
   worker runs it from the stored times.

Record both times of step 2 in the evidence.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X17 — a late pagehide report of an old document

Use a site that moves from a login form to a page with another login or error form of a frame
that is removed late (a slow redirect, an iframe login that is removed after the next page has
started). Watch the badge and the popup.

Expected: a report that a removed or replaced document sends late does not count as the new
page's state: a failed login or a redirect to another login form gives no Save question. (The
e2e run observed `documentLifecycle` `"pending_deletion"` for a removed iframe but never a truly
late report.)

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X18 — a prerendered page that the tab later shows

In Chrome with preloading on, type a login page's address so that Chrome prerenders it (the
address bar suggestion), then open it. Press the popup on it.

Expected: the page is a fill target and, after a working login that leaves the form, a Save
question follows. If the popup lists no account for the shown page, or a working login gives a
false "gone" and a question that it should not, record it. The content script reports its page
state again at `prerenderingchange` (final review, H), so the shown page enters the frame table;
the e2e Chromium does not prerender, so only this check sees a real activation.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X19 — no badge on chrome:// pages and PDFs

Do a working login, then within 15 s go to `chrome://version` or a PDF in the same tab. Open the
popup there.

Expected: Chrome has cleared the badge at the navigation (R20), so there is no cue on that page;
the popup still shows the prompt. This is a known v1 limit, not a failure.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

### X20 — the extension keeps its pairing over a Chrome restart

1. Quit Chrome fully (Cmd+Q) and start it again. Do not open the popup yet.
2. Open a site with a Login. Open DevTools (Option+Command+I), Console, and in the context list at
   the top of the console choose "p2pass" (the extension's content script world, not "top"). Run
   `await chrome.storage.local.get(null)`.
   Expected: it throws "Access to storage is not allowed from this context.": a content script
   cannot read the token, also after a restart before any popup opened.
3. Open the popup on that site.
   Expected: no new pairing is needed; the popup lists the account.

| Date | Build | Result | Evidence |
|---|---|---|---|
|  |  |  |  |

