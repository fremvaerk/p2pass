// Whether the frame shows a visible password field (design 2026-11-19 §7.4 step 2): the
// background reads the success sign of a capture from these reports. The content script reports
// the answer at the load and at each change of it.

import { hasVisiblePasswordField } from "./detect.ts";

/** The time from a change of the page to its check, in ms. */
const CHECK_DELAY_MS = 100;

/**
 * Calls `check` `CHECK_DELAY_MS` after a change of the DOM (nodes, attributes, text), of the
 * page's visibility or of the window's size. The changes within that time share one check. The
 * time does not start again at each change, so a page that changes all the time is still checked.
 * Gives the function that stops the watch.
 */
export function watchPage(check: () => void): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const run = () => {
    timer = undefined;
    try {
      check();
    } catch {
      // Nothing of a check reaches the page.
    }
  };
  const schedule = () => {
    if (timer === undefined) {
      timer = setTimeout(run, CHECK_DELAY_MS);
    }
  };
  const observer = new MutationObserver(schedule);
  // `characterData`: a change of the text of a `<style>` can hide or show a field.
  observer.observe(document, {
    subtree: true,
    childList: true,
    attributes: true,
    characterData: true,
  });
  document.addEventListener("visibilitychange", schedule);
  window.addEventListener("resize", schedule);
  return () => {
    observer.disconnect();
    document.removeEventListener("visibilitychange", schedule);
    window.removeEventListener("resize", schedule);
    clearTimeout(timer);
    timer = undefined;
  };
}

/**
 * Sends the answer now, and then each time it changes. The function that it gives sends the
 * answer again also when it did not change: the background asks every frame of a tab after a new
 * top document (ruling R15). At `pagehide` the frame reports no field: its document goes away (a
 * removed frame, a navigation) or into the back/forward cache, so that a frame that is gone does
 * not keep a field in the background's table. At a `pageshow` from that cache it reports again,
 * and so it does at `prerenderingchange`, when the tab shows a prerendered page: the background
 * does not count a report of a prerendered document (its sender is not active).
 */
export function installPageState(
  send: (state: { has_password_field: boolean }) => void,
): () => void {
  let last: boolean | undefined;
  const report = (always: boolean) => {
    const now = hasVisiblePasswordField(document);
    if (always || now !== last) {
      last = now;
      send({ has_password_field: now });
    }
  };
  report(false);
  watchPage(() => report(false));
  window.addEventListener("pagehide", () => {
    try {
      last = false;
      send({ has_password_field: false });
    } catch {
      // Nothing of a report reaches the page.
    }
  });
  window.addEventListener("pageshow", (event) => {
    try {
      if (event.persisted) {
        report(true);
      }
    } catch {
      // Nothing of a report reaches the page.
    }
  });
  document.addEventListener("prerenderingchange", () => {
    try {
      report(true);
    } catch {
      // Nothing of a report reaches the page.
    }
  });
  return () => report(true);
}
