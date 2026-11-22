// The content script for the tabs that are open at an install or a reload of the extension. Chrome
// puts the manifest's content script only into documents that load after it; a tab that was open
// keeps no script, or the script of the extension before the reload, which can no longer reach it.
// Such a tab registers no login form, so the popup marks every Login "Not for this site" until the
// user reloads the tab. The background puts the script into every frame of these tabs
// (`scripting`, `host_permissions`); a frame where the script runs already starts no second one
// (`content/main.ts`).
//
// Known limit: Chrome refuses an `allFrames` injection when the top frame is not accessible (a
// `file:` or `about:blank` page), also for an http or https iframe in it, so such a frame gets the
// script only at its next load. Listing the frames for an injection by document would need the
// `webNavigation` permission.

/** The tabs whose frames get the content script: the manifest's `content_scripts` matches. */
const CONTENT_MATCHES = ["http://*/*", "https://*/*"];

/** Whether the `onInstalled` reason is an install or an update of the extension (a reload of an
 * unpacked extension is an update), not a Chrome or shared module update. */
export function injectsOn(reason: string): boolean {
  return reason === "install" || reason === "update";
}

/** Puts `content.js` into every frame of each open http and https tab. A tab that refuses it (an
 * error page, a discarded tab) gets it at its next load. */
export async function injectOpenTabs(): Promise<void> {
  const tabs = await chrome.tabs.query({ url: CONTENT_MATCHES });
  await Promise.all(
    tabs.map(async (tab) => {
      if (tab.id === undefined) {
        return;
      }
      try {
        await chrome.scripting.executeScript({
          target: { tabId: tab.id, allFrames: true },
          files: ["content.js"],
        });
      } catch {
        // Not allowed in this tab now.
      }
    }),
  );
}
