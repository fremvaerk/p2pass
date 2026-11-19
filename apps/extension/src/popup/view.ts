// The views of the popup (design 2026-11-19 §7, §9): functions from a state of the background to
// DOM nodes, with the actions that their controls call. Titles, usernames, vault names and site
// names come from the vaults and from web origins: each goes into the DOM as text
// (`textContent`, `append` of a string, an attribute value), never as markup.

import type {
  Account,
  PendingView,
  SearchResult,
  SearchView,
  Site,
  StateView,
} from "../shared/internal.ts";
import type { VaultId } from "../shared/protocol.ts";

/** The texts of the popup (design §7). The last group has no text in the design. */
export const TEXT = {
  notRunning: "p2pass is not running. Start p2pass, then open this popup again.",
  connectTitle: "Connect this browser to p2pass",
  connect: "Connect",
  defaultName: "Chrome",
  confirm: "Confirm in p2pass",
  noVaults: "This browser has no vaults. Choose vaults in p2pass, Settings, Connected apps.",
  locked: "p2pass is locked",
  unlock: "Unlock p2pass",
  notForSite: "Not for this site",
  openEntry: "Open in p2pass",
  notSecure: "Not secure (http)",
  save: "Save",
  notNow: "Not now",
  update: "Update",
  saveTitle: (site: string) => `Save login for ${site}?`,
  updateTitle: (username: string) => `Update password for ${username}?`,
  waiting: (site: string) => `Unlock p2pass to save the login for ${site}.`,
  // Builder's texts: the button of the no-vaults state (it sends `ShowApp`), and the accessible
  // names of the fields that have no visible label.
  openApp: "Open p2pass",
  username: "Username",
  vault: "Vault",
} as const;

/** What the controls of a view call. */
export type Actions = {
  fill(ref: string): void;
  openEntry(ref: string): void;
  pair(label: string): void;
  showApp(): void;
  save(id: string, vaultId: VaultId, username: string): void;
  update(id: string, ref: string): void;
  notNow(id: string): void;
};

/** What the user typed into a view, for the next view of the same state: the name of the
 * pairing form, the username and the vault of the prompt of one pending save. A choice among
 * entries is not kept: each state answer has new refs. */
export type Kept = {
  label?: string;
  prompt?: { id: string; username: string; vaultId: string };
};

/** The longest label that the desktop takes, in UTF-8 bytes (design §4.3). */
const LABEL_LIMIT = 64;
const encoder = new TextEncoder();

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...children: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) {
    if (name === "text") {
      node.textContent = value;
    } else {
      node.setAttribute(name, value);
    }
  }
  node.append(...children);
  return node;
}

function button(text: string, kind: string, onClick: () => void): HTMLButtonElement {
  const node = el("button", { type: "button", class: kind, text });
  node.addEventListener("click", onClick);
  return node;
}

/** The host of `origin` (with its port when it has one). */
function hostOf(origin: string): string {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
}

/** The view of `state`; `undefined` (the background failed) and an unknown kind show the
 * not-running text, which asks to open the popup again. */
export function renderState(
  state: StateView | undefined,
  actions: Actions,
  kept: Kept = {},
): Node {
  switch (state?.kind) {
    case "not-paired":
      return pairForm(actions, kept.label);
    case "pairing":
      return notice([el("h1", { text: TEXT.confirm })]);
    case "locked":
      return locked(state.pending, actions);
    case "no-vaults":
      return notice([
        el("p", { text: TEXT.noVaults }),
        button(TEXT.openApp, "primary", () => actions.showApp()),
      ]);
    case "ready":
      return ready(state, actions, kept);
    default:
      return notice([el("p", { text: TEXT.notRunning })]);
  }
}

/** The values that `renderState` keeps from the view in `root`. */
export function readKept(root: HTMLElement): Kept {
  const kept: Kept = {};
  const label = root.querySelector<HTMLInputElement>('input[data-keep="label"]');
  if (label !== null) {
    kept.label = label.value;
  }
  const prompt = root.querySelector<HTMLElement>(".prompt[data-id]");
  const username =
    prompt === null ? null : prompt.querySelector<HTMLInputElement>('input[data-keep="username"]');
  if (prompt !== null && username !== null) {
    kept.prompt = {
      id: prompt.dataset.id ?? "",
      username: username.value,
      vaultId: prompt.dataset.vault ?? "",
    };
  }
  return kept;
}

/** The search results: a result of a site of the target tab fills; any other offers to open
 * its entry in p2pass. */
export function renderResults(view: SearchView | undefined, actions: Actions): Node {
  const list = document.createDocumentFragment();
  for (const result of view?.results ?? []) {
    list.append(resultRow(result, actions));
  }
  return list;
}

function notice(children: Node[]): HTMLElement {
  return el("section", { class: "notice" }, ...children);
}

function pairForm(actions: Actions, label: string | undefined): HTMLElement {
  const title = el("h1", { id: "pair-title", text: TEXT.connectTitle });
  const name = el("input", {
    type: "text",
    "aria-labelledby": "pair-title",
    autocomplete: "off",
    spellcheck: "false",
  });
  name.value = label ?? TEXT.defaultName;
  name.dataset.keep = "label";
  const connect = el("button", { type: "submit", class: "primary", text: TEXT.connect });
  const valid = () => {
    const bytes = encoder.encode(name.value.trim()).length;
    return bytes > 0 && bytes <= LABEL_LIMIT;
  };
  const check = () => {
    connect.disabled = !valid();
  };
  name.addEventListener("input", check);
  check();
  const form = el("form", { class: "notice" }, title, name, connect);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (valid()) {
      actions.pair(name.value.trim());
    }
  });
  return form;
}

/** Locked: with a pending save whose check waits for the unlock, its text too (design §7.4
 * step 4, §7.5). */
function locked(pending: PendingView | undefined, actions: Actions): HTMLElement {
  const children: Node[] = [el("h1", { text: TEXT.locked })];
  if (pending !== undefined) {
    children.push(el("p", { text: TEXT.waiting(pending.site) }));
  }
  children.push(button(TEXT.unlock, "primary", () => actions.showApp()));
  return notice(children);
}

function ready(state: StateView, actions: Actions, kept: Kept): Node {
  const view = document.createDocumentFragment();
  if (state.pending !== undefined) {
    view.append(prompt(state.pending, actions, kept));
  }
  for (const site of state.sites) {
    if (site.accounts.length > 0) {
      view.append(siteGroup(site, actions));
    }
  }
  return view;
}

function siteGroup(site: Site, actions: Actions): HTMLElement {
  const head = el("h2", { class: "site-head" }, el("span", { text: hostOf(site.origin) }));
  if (!site.secure) {
    head.append(el("span", { class: "insecure", text: TEXT.notSecure }));
  }
  const group = el("section", { class: "site" }, head);
  for (const account of site.accounts) {
    group.append(accountButton(account, () => actions.fill(account.ref)));
  }
  return group;
}

/** The parts of an account: an initial, the title with the vault name, the username, and
 * `extra` under them. */
function accountParts(account: Account, extra: Node[] = []): Node[] {
  const initial = Array.from(account.title.trim() || account.username.trim())[0] ?? "";
  return [
    el("span", { class: "tile", "aria-hidden": "true", text: initial.toUpperCase() }),
    el(
      "span",
      { class: "names" },
      el(
        "span",
        { class: "line" },
        el("span", { class: "title", text: account.title }),
        el("span", { class: "vault", text: account.vaultName }),
      ),
      el("span", { class: "username", text: account.username }),
      ...extra,
    ),
  ];
}

/** An account that fills: the arrow keys move between these rows, Enter fills. */
function accountButton(account: Account, onClick: () => void, extra: Node[] = []): HTMLElement {
  const row = el("button", { type: "button", class: "account" }, ...accountParts(account, extra));
  row.dataset.nav = "";
  row.addEventListener("click", onClick);
  return row;
}

function resultRow(result: SearchResult, actions: Actions): HTMLElement {
  if (result.fillable) {
    const extra =
      result.secure === false ? [el("span", { class: "insecure", text: TEXT.notSecure })] : [];
    const row = accountButton(result, () => actions.fill(result.ref), extra);
    row.classList.add("result");
    return row;
  }
  const open = button(TEXT.openEntry, "small", () => actions.openEntry(result.ref));
  open.dataset.nav = "";
  const note = el("span", { class: "note", text: TEXT.notForSite });
  const other = el("span", { class: "other" }, note, open);
  return el("div", { class: "account result" }, ...accountParts(result, [other]));
}

/** The prompt of a pending save at the top of the ready state (design §7.4 step 4). */
function prompt(pending: PendingView, actions: Actions, kept: Kept): HTMLElement {
  const section = el("section", { class: "prompt" });
  section.dataset.id = pending.id;
  const notNow = button(TEXT.notNow, "secondary", () => actions.notNow(pending.id));
  if (pending.kind === "waiting") {
    // A ready state does not carry it (it comes with `locked`); shown the same way.
    section.append(
      el("p", { text: TEXT.waiting(pending.site) }),
      button(TEXT.unlock, "primary", () => actions.showApp()),
    );
    return section;
  }
  const heading = el("h2", { class: "prompt-title" });
  if (pending.kind === "changed") {
    section.append(heading, ...updatePart(pending, pending.candidates, heading, notNow, actions));
    return section;
  }
  const own = kept.prompt?.id === pending.id ? kept.prompt : undefined;
  const username = el("input", {
    type: "text",
    "aria-label": TEXT.username,
    autocomplete: "off",
    spellcheck: "false",
  });
  username.value = own?.username ?? pending.username;
  username.dataset.keep = "username";
  const vault = el("select", { "aria-label": TEXT.vault });
  for (const row of pending.vaults) {
    vault.append(el("option", { value: row.id, text: row.name }));
  }
  const known = (id: string | undefined) => pending.vaults.some((row) => row.id === id);
  const chosen = known(own?.vaultId) ? own?.vaultId : pending.lastVault;
  if (chosen !== undefined && known(chosen)) {
    vault.value = chosen;
  }
  // The vault select is out of the DOM in the update prompt: its value stays readable here.
  section.dataset.vault = vault.value;
  vault.addEventListener("change", () => {
    section.dataset.vault = vault.value;
  });
  const save = button(TEXT.save, "primary", () =>
    actions.save(pending.id, vault.value, username.value),
  );
  save.disabled = pending.vaults.length === 0;
  const body = el("div", { class: "prompt-body" });
  // A username that exactly equals that of accounts of the site: the update prompt for them, so
  // that Save does not write a second entry for one account.
  let shown: string | null = null;
  const show = () => {
    const matches = pending.siteAccounts.filter((account) => account.username === username.value);
    const key = matches.map((account) => account.ref).join(" ");
    if (key === shown) {
      return;
    }
    shown = key;
    if (matches.length === 0) {
      heading.textContent = TEXT.saveTitle(pending.site);
      body.replaceChildren(vault, el("div", { class: "buttons" }, save, notNow));
    } else {
      body.replaceChildren(...updatePart(pending, matches, heading, notNow, actions));
    }
  };
  username.addEventListener("input", show);
  show();
  section.append(heading, username, body);
  return section;
}

/** The update part of a prompt for `entries`: the site and the entries with their vault and
 * stored username. With more than one, Update waits for the user's choice. The heading names
 * the stored username of the chosen entry (or the one that all entries have). */
function updatePart(
  pending: PendingView,
  entries: Account[],
  heading: HTMLElement,
  notNow: HTMLElement,
  actions: Actions,
): Node[] {
  let chosen: Account | null = entries.length === 1 ? entries[0] : null;
  const update = button(TEXT.update, "primary", () => {
    if (chosen !== null) {
      actions.update(pending.id, chosen.ref);
    }
  });
  const first = entries[0]?.username;
  const shared =
    first !== undefined && entries.every((entry) => entry.username === first)
      ? first
      : pending.username;
  const refresh = () => {
    heading.textContent = TEXT.updateTitle(chosen?.username ?? shared);
    update.disabled = chosen === null;
  };
  let list: HTMLElement;
  if (entries.length === 1) {
    list = el("div", { class: "entry" }, ...accountParts(entries[0]));
  } else {
    list = el("div", { class: "choices" });
    for (const entry of entries) {
      const radio = el("input", { type: "radio", name: "entry" });
      radio.addEventListener("change", () => {
        chosen = entry;
        refresh();
      });
      list.append(el("label", { class: "entry choice" }, radio, ...accountParts(entry)));
    }
  }
  refresh();
  return [
    el("p", { class: "prompt-site", text: pending.site }),
    list,
    el("div", { class: "buttons" }, update, notNow),
  ];
}
