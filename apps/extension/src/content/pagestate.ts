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

/** Sends the answer now, and then each time it changes. */
export function installPageState(send: (state: { has_password_field: boolean }) => void): void {
  let last: boolean | undefined;
  const check = () => {
    const now = hasVisiblePasswordField(document);
    if (now !== last) {
      last = now;
      send({ has_password_field: now });
    }
  };
  check();
  watchPage(check);
}
