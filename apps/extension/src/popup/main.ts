// The popup (design 2026-11-19 §7, §9). At each open, and at each `Refresh` of the background, it
// asks for the state of its target tab and shows it (`view.ts`). It stores nothing: what it shows
// lives only while it is open, and a state other than ready (`Locked` among them) clears the
// accounts, the prompt, the typed values and the search. It never receives a password: it names
// an account by the `ref` of the newest state answer.

import type { Done, PopupMessage, SearchView, StateView } from "../shared/internal.ts";
import { type Actions, readKept, renderResults, renderState } from "./view.ts";

const stateRoot = document.getElementById("state") as HTMLElement;
const searchBox = document.getElementById("search") as HTMLElement;
const query = document.getElementById("query") as HTMLInputElement;
const results = document.getElementById("results") as HTMLElement;

/** Sends `message` to the background; `undefined` when it gave no answer. */
async function send<T>(message: PopupMessage): Promise<T | undefined> {
  try {
    return (await chrome.runtime.sendMessage(message)) as T | undefined;
  } catch {
    return undefined;
  }
}

/** The target tab: the `tab` query of the popup's URL when it has one (the tests), else the
 * active tab of the popup's window. */
async function targetTab(): Promise<number | null> {
  const param = new URLSearchParams(location.search).get("tab");
  if (param !== null && /^\d{1,15}$/.test(param)) {
    return Number(param);
  }
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab?.id ?? null;
  } catch {
    return null;
  }
}

const tab = targetTab();
/** The number of the newest state call: an older answer is not shown. */
let stateCall = 0;
/** Increases at each state shown: the refs of an older state, and of the searches made with it,
 * are gone. */
let epoch = 0;
/** An action runs: the popup takes no other until its answer. */
let acting = false;
/** A search is wanted for the current query; `searching` while one runs (at most one at a time:
 * a connection takes at most 8 open requests, design §4.2). */
let searchWanted = false;
let searching = false;

async function loadState(): Promise<void> {
  const call = ++stateCall;
  const tabId = await tab;
  const state =
    tabId === null ? undefined : await send<StateView>({ type: "PopupState", tab: tabId });
  if (call === stateCall) {
    show(state);
  }
}

function show(state: StateView | undefined): void {
  epoch += 1;
  const kept = readKept(stateRoot);
  const active = document.activeElement;
  const focusKey =
    active instanceof HTMLElement && stateRoot.contains(active) ? active.dataset.keep : undefined;
  stateRoot.replaceChildren(renderState(state, actions, kept));
  // The results hold refs of the older state.
  results.replaceChildren();
  const ready = state?.kind === "ready";
  searchBox.hidden = !ready;
  if (!ready) {
    query.value = "";
  } else if (query.value !== "") {
    // The background gives no result while a state call runs and after a push: search again.
    requestSearch();
  }
  placeFocus(focusKey);
}

/** Focus goes back to the kept field that had it. If the focus is lost: the first account of a
 * site, else the search field. */
function placeFocus(focusKey: string | undefined): void {
  if (focusKey !== undefined) {
    for (const field of stateRoot.querySelectorAll<HTMLElement>("[data-keep]")) {
      if (field.dataset.keep === focusKey) {
        field.focus();
        if (field instanceof HTMLInputElement) {
          field.setSelectionRange(field.value.length, field.value.length);
        }
        return;
      }
    }
  }
  if (document.activeElement !== null && document.activeElement !== document.body) {
    return;
  }
  const first = stateRoot.querySelector<HTMLElement>(".site .account");
  if (first !== null) {
    first.focus();
  } else if (!searchBox.hidden) {
    query.focus();
  }
}

function requestSearch(): void {
  searchWanted = true;
  if (!searching) {
    void runSearches();
  }
}

async function runSearches(): Promise<void> {
  searching = true;
  try {
    while (searchWanted) {
      searchWanted = false;
      const text = query.value;
      const at = epoch;
      if (text === "" || searchBox.hidden) {
        results.replaceChildren();
        continue;
      }
      const answer = await send<SearchView>({ type: "PopupSearch", query: text });
      // A newer query or a newer state makes this answer old.
      if (!searchWanted && at === epoch && query.value === text) {
        results.replaceChildren(renderResults(answer, actions));
      }
    }
  } finally {
    searching = false;
  }
}

/**
 * Sends one action. On `ok: true`, the actions that `close` names close the popup. Every other
 * outcome asks for the state again. `ok: false` of a save or an update says only that no write is
 * confirmed (it may have happened in p2pass): the popup shows no text about it.
 */
async function act(message: PopupMessage, close: boolean): Promise<void> {
  if (acting) {
    return;
  }
  acting = true;
  stateRoot.inert = true;
  searchBox.inert = true;
  try {
    const done = await send<Done>(message);
    if (close && done?.ok === true) {
      window.close();
      return;
    }
  } finally {
    acting = false;
    stateRoot.inert = false;
    searchBox.inert = false;
  }
  // Not inert any more: the new view can take the focus.
  await loadState();
}

const actions: Actions = {
  fill: (ref) => void act({ type: "PopupFill", ref }, true),
  openEntry: (ref) => void act({ type: "PopupOpenEntry", ref }, true),
  pair: (label) => void act({ type: "PopupPair", label }, false),
  showApp: () => void act({ type: "PopupShowApp" }, false),
  save: (id, vaultId, username) => void act({ type: "PopupSave", id, vaultId, username }, true),
  update: (id, ref) => void act({ type: "PopupUpdate", id, ref }, true),
  notNow: (id) => void act({ type: "PopupNotNow", id }, false),
};

query.addEventListener("input", requestSearch);

// The arrow keys move between the accounts, the search field and the results; Enter on an
// account (a button) fills.
document.addEventListener("keydown", (event) => {
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") {
    return;
  }
  const items = [...document.querySelectorAll<HTMLElement>("[data-nav]")].filter(
    (item) => item.closest("[hidden]") === null,
  );
  const at = items.indexOf(document.activeElement as HTMLElement);
  if (at === -1) {
    return;
  }
  event.preventDefault();
  items[at + (event.key === "ArrowDown" ? 1 : -1)]?.focus();
});

// Content scripts' messages reach the popup too (`Captured` holds a password): the popup reads
// only the type of a message from the background (no tab), and it answers none.
chrome.runtime.onMessage.addListener((message: unknown, sender) => {
  if (
    sender.id === chrome.runtime.id &&
    sender.tab === undefined &&
    typeof message === "object" &&
    message !== null &&
    (message as { type?: unknown }).type === "Refresh"
  ) {
    void loadState();
  }
});

void loadState();
