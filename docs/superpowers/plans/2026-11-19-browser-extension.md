# Browser extension, phase 2a — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Chrome MV3 extension that pairs with the p2pass desktop app, fills Logins from the toolbar popup, searches Logins, and saves or updates a login after a working submit, with a "Previous password" row in the desktop detail.

**Architecture:** The desktop app serves a unix socket (`ext.sock`) on its tokio runtime; a std-only native host binary in the app bundle forwards Chrome's native-messaging frames to it verbatim. Core owns every rule that touches a secret or the ACL: the origin match, the `clients` table (schema v2), the connected-app reads and the writes that check the client inside the write transaction. The extension (TypeScript, esbuild, no UI framework) has a background service worker (the only part that talks to the host), a content script (detection, fill, capture, page state) and a popup (UI only, never a password).

**Tech Stack:** Rust 2024 workspace (rusqlite, tokio, serde_json, `url`, a public suffix list crate), Slint 1.18 desktop, macOS LaunchServices; TypeScript, esbuild, Node 26 `node --test` (type stripping), Playwright with Chromium.

**Spec:** `docs/superpowers/specs/2026-11-19-browser-extension-design.md` (approved 2026-11-19, `cc3ef79`; "the design"). It builds on `docs/superpowers/specs/2026-08-23-p2pass-design.md` ("the base spec") §9. Read the design section that each task names before you start it.

## Global Constraints

- Work on `main`, no worktree. Conventional commit messages. No AI co-author line. No push.
- Every answer to the user is in ASD-STE100; repository files keep their own style.
- Framing on every hop: a `u32` length in native byte order, then that many bytes of UTF-8 JSON, at most 1 MiB (1,048,576 bytes). A malformed, oversize or unknown message closes the connection (design §4.2, §5).
- A password on the wire is a lower-case hex string of its UTF-8 bytes (`HexSecret`), never a JSON string (design §5).
- Socket: `$HOME/Library/Application Support/p2pass/ext.sock`, mode 0600, in the 0700 data directory (design §4.1, §4.2).
- Native messaging host name `dk.fremvaerk.p2pass`; binary `p2pass.app/Contents/MacOS/p2pass-native-host`; manifest directory `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`; bundle id `dk.fremvaerk.p2pass.desktop` (design §4.1).
- Limits: 16 connections; 8 open requests per connection; one pairing dialog (another `Pair` gets `Busy`); pairing timeout 2 minutes; label ≤ 64 UTF-8 bytes; `PopupSearch` ≤ 50 items and ≤ 1 MiB (design §4.2, §4.3, §5).
- Times: success-sign decision 15 s after the capture, settle time 3 s; pending save expiry 10 minutes; at most one capture per frame per second; host connect retry up to 10 s after one app start (design §4.1, §7.4).
- Origins: only `https://host[:port]` and `http://host[:port]`; schemes must be equal; a URL without a scheme is `https:`; explicit port matches only that port, no port matches only the scheme's default; registrable domain from the public suffix list with the private section; an IP or a single-label host matches only itself (design §6.2).
- No new `Login` field and no change to a synced record format (design §2.1).
- Desktop: only `apps/desktop/src/core_api.rs` names `p2pass_core`, one `pub use` per line; each new name is also added to `core_api_allowed` in `scripts/check.sh`. Synchronous core calls never run on the UI thread or on an async worker (`dispatch_blocking` / `spawn_blocking`).
- No secret (password, token, frame body) in a log line, an error text, a panic message or `Debug` output.
- Extension: TypeScript, no UI framework, no runtime npm dependency; dev dependencies at exact versions, a committed `package-lock.json`, installed with `npm ci --ignore-scripts`. `minimum_chrome_version` is the first version that has every API the extension uses, at least `"106"`. Permissions: `nativeMessaging`, `storage`, plus `alarms` (design §7.4 expiry); content scripts for `http://*/*` and `https://*/*` in all frames; no `externally_connectable`. Any other permission needs a line in the task report with its reason.
- UI texts, exact (design §7, §8):
  - Popup: `Connect this browser to p2pass` · `Connect` · default name `Chrome` · `Confirm in p2pass` · `This browser has no vaults. Choose vaults in p2pass, Settings, Connected apps.` · `p2pass is locked` · `Unlock p2pass` · `p2pass is not running. Start p2pass, then open this popup again.` · `Not for this site` · `Open in p2pass` · `Not secure (http)` · `Save login for <site>?` · `Save` · `Not now` · `Update password for <username>?` · `Update` · `Unlock p2pass to save the login for <site>.`
  - Desktop: `Connect Chrome?` · `Chrome (<label>) wants to connect to p2pass.` · `Vaults this browser can use` · `Allow` · `Don't Allow` · Settings section `Connected apps` · `No browser is connected.` · `Remove…` · `Remove Chrome (<label>)? It must connect again before it can fill.` · `Previous password` · `Changed <time>` where `<time>` is `sync_time_text(changed_at)` (`apps/desktop/src/controller/sync_details.rs`).
- Shortcut: `_execute_action` with suggested key `Command+Shift+L` (`MacCtrl` not used).

## Review Focus

1. **A login form that a page builds late, or moves into a new frame** (single-page apps): the popup still finds it, because every popup open probes all frames again. Tests: Task 13 `late_form_registers` (`late-form.html` adds the form 1 s after load); Task 16 `late_form_fills` (the popup opens after 2 s and fills).
2. **Inputs that a page framework controls** (the value is read from `input` events): after a fill, the page's own submit handler sees the values. Test: Task 13 `fill_sets_values_page_sees_them` (`controlled.html` keeps its own state from `input` events and shows it).
3. **Entry URLs as users type them**: a path, a query, upper case, `www.`, a trailing space, a trailing dot. They match on the host rule only. Test: Task 2 table rows (`https://WWW.Example.com/login?x=1 ` and `example.com.` match `https://example.com`).
4. **The desktop app quits or crashes while the popup waits** (a fill, a search, a pairing): the popup leaves the waiting state and shows `p2pass is not running…`; no promise stays open. Tests: Task 12 `port.test.ts` (a close rejects open requests with `Disconnected`); Task 16 `mock_exits_during_get_credential`.
5. **The popup on a page that is not a web page** (`chrome://newtab`, the PDF viewer, a `file:` URL, `about:blank`): the popup shows only the search, with no error. Tests: Task 12 `api.test.ts` (a probe that fails gives `sites: []`); Task 16 `popup_on_about_blank_shows_search_only`.

---

## File Structure

| Path | Task | Responsibility |
|---|---|---|
| `crates/core/src/ipc.rs` | 1 | Local socket framing and `HexSecret` (moved from `apps/headless`) |
| `crates/core/src/origin.rs` | 2 | `Origin`, the match rule of design §6.2 |
| `crates/core/src/store/schema_v2.sql`, `store/mod.rs` | 3 | Migration 2: `clients`, `client_vaults`; client store functions |
| `crates/core/src/clients.rs` | 3 | `ClientApi`: create, find, list, set vaults, remove; `CoreEvent::ClientsChanged` |
| `crates/core/src/connected.rs` | 4 | `ConnectedApi`: the connected-app reads and writes, client checks in the write transaction |
| `crates/core/src/entry.rs` | 4 | `EntryApi::previous_password` |
| `apps/desktop/src/connect/{mod,proto,server,pairing}.rs` | 5 | Socket server, protocol types, auth, limits, pushes, pairing desk, `ConnectUi` seam |
| `apps/desktop/src/connect/handlers.rs` | 6 | The entry messages |
| `apps/desktop/tests/connect.rs` | 5, 6 | Server tests over a real socket, fake UI |
| `apps/extension/` (scaffold, `src/shared/`) | 7 | npm project, esbuild, manifest with `key`, protocol types, hex |
| `apps/native-host/` | 8 | The std-only host; `make-app.sh` bundles and signs it |
| `apps/desktop/src/connect/host_manifest.rs`, `bridge/connect.rs`, `controller/connected.rs`, `ui/pairing.slint`, `main.rs` | 9 | Pairing dialog, Show app, Open entry, server start, host manifest |
| `apps/desktop/src/controller/connected.rs`, `controller/settings.rs`, `ui/settings.slint` | 10 | Settings › Connected apps |
| `apps/desktop/src/controller/detail.rs`, `ui/detail.slint` | 11 | The "Previous password" row |
| `apps/extension/src/background/` | 12, 14 | Contexts, port and epochs, frame registry, popup API; pending saves |
| `apps/extension/src/content/` | 13 | Detection, register/probe, fill, capture, page state |
| `apps/extension/src/popup/` | 15 | The popup states |
| `apps/extension/test/e2e/` | 16 | Playwright suite, fixture site, mock native host |
| docs (base spec, ADRs, manual) | 17 | Spec and ADR amendments, `docs/testing/extension-manual.md` |

---

### Task 1: Move the socket framing and `HexSecret` into core

A refactor with no behavior change, so that the desktop server can use the same framing and secret type as the backup node.

**Files:**
- Create: `crates/core/src/ipc.rs` (content of `apps/headless/src/frame.rs` plus `HexSecret` from `apps/headless/src/proto.rs:120-215`, with their tests)
- Modify: `crates/core/src/lib.rs` (`pub mod ipc;`), `apps/headless/src/proto.rs`, `apps/headless/src/main.rs` (module list), every headless file that imports `crate::frame` or `crate::proto::HexSecret` (`client.rs`, `ops.rs`, `service.rs`, `service_tests.rs`)
- Delete: `apps/headless/src/frame.rs`

**Interfaces:**
- Produces: `p2pass_core::ipc::{MAX_FRAME, read_frame, write_frame, HexSecret}` with the exact signatures of today (`read_frame<R: AsyncRead + Unpin>(&mut R) -> io::Result<Option<Zeroizing<Vec<u8>>>>`, `write_frame<W: AsyncWrite + Unpin>(&mut W, &[u8]) -> io::Result<()>`, `HexSecret::{encode(&str), decode(&self) -> Option<Zeroizing<String>>}`). `HexSecret::from_text` becomes `#[cfg(any(test, feature = "testutil"))] pub fn from_text`, so headless tests keep it (headless dev-depends on core with `testutil`; add that dev-dependency feature if it is missing).

- [ ] **Step 1:** `git mv apps/headless/src/frame.rs crates/core/src/ipc.rs`; move `HexSecret` and its impls and tests from `proto.rs` into `ipc.rs`; keep the module docs, update them to name both users (the backup node's control socket and the desktop's `ext.sock`).
- [ ] **Step 2:** Change the headless imports to `p2pass_core::ipc::…`. No other change.
- [ ] **Step 3:** Run `cargo test -p p2pass-core ipc` and `cargo test -p p2pass-headless --features test-seams`. Expected: the moved tests pass in core; headless passes unchanged.
- [ ] **Step 4:** Run `cargo clippy --workspace --all-targets -- -D warnings`. Expected: clean.
- [ ] **Step 5:** Commit: `refactor(core): move the socket framing and HexSecret into core (ipc)`.

### Task 2: The origin and the match rule (core)

Design §6.2. No caller yet; Task 4 uses it.

**Files:**
- Create: `crates/core/src/origin.rs`
- Modify: `crates/core/src/lib.rs` (`pub mod origin;`), `crates/core/Cargo.toml` (add `url = "2.5.8"`, the version already in `Cargo.lock`, and one public suffix list crate with the list compiled in, pinned to an exact version; it must classify private-section suffixes such as `github.io`)

**Interfaces:**
- Produces:
  - `pub enum Scheme { Https, Http }`
  - `pub struct Origin { scheme: Scheme, host: String, port: u16 }` (host: ASCII/IDNA, lower case, no trailing dot; port: explicit or the scheme default), with `pub fn parse(s: &str) -> Option<Origin>`, `pub fn scheme(&self) -> Scheme`, `pub fn host(&self) -> &str`, `pub fn port(&self) -> u16`, `pub fn is_secure(&self) -> bool` (`Https`), `pub fn to_entry_url(&self) -> String` (`https://example.com`, with `:port` only when it is not the default; this is the URL save-on-submit stores).
  - `pub fn url_matches(entry_url: &str, origin: &Origin) -> bool`
  - `pub fn entry_matches(urls: &[String], origin: &Origin) -> bool` (any URL matches)

`Origin::parse` accepts exactly what Chrome puts in `sender.origin` (`scheme://host[:port]`, no path, no user info, no query): it refuses `"null"`, other schemes, a path other than empty, and a host that does not parse. `url_matches` parses `entry_url` after `trim()`; a value without `://` gets `https://` in front; then the rules of the design §6.2 in order: scheme equal; port equal (the parsed URL's `port_or_known_default`); host equal, or (both hosts are domain names with a registrable domain and the registrable domains are equal). IP addresses (v4 and v6) and single-label hosts never use the registrable-domain branch.

- [ ] **Step 1: Write the failing tests** in `origin.rs` `mod tests`, as one table test `match_table` with rows `(entry_url, origin, expected)`, and the parse tests:

```rust
const ROWS: &[(&str, &str, bool)] = &[
    ("https://example.com", "https://example.com", true),
    ("https://example.com/login?x=1", "https://example.com", true),
    ("https://WWW.Example.com/login?x=1 ", "https://example.com", true),
    ("example.com.", "https://example.com", true),
    ("example.com", "https://example.com", true),
    ("example.com", "http://example.com", false),
    ("http://example.com", "http://example.com", true),
    ("http://example.com", "https://example.com", false),
    ("https://example.com", "http://example.com", false),
    ("https://mail.google.com", "https://accounts.google.com", true),
    ("https://google.com", "https://evilgoogle.com", false),
    ("https://alice.github.io", "https://bob.github.io", false),
    ("https://alice.github.io/x", "https://alice.github.io", true),
    ("https://example.co.uk", "https://shop.example.co.uk", true),
    ("https://co.uk", "https://example.co.uk", false),
    ("https://example.com:8443", "https://example.com:8443", true),
    ("https://example.com:8443", "https://example.com", false),
    ("https://example.com", "https://example.com:8443", false),
    ("https://example.com:443", "https://example.com", true),
    ("http://172.16.16.11:8123", "http://172.16.16.11:8123", true),
    ("http://172.16.16.11:8123", "http://172.16.16.12:8123", false),
    ("http://[::1]:3000", "http://[::1]:3000", true),
    ("http://localhost:3000", "http://localhost:3000", true),
    ("http://router", "http://router", true),
    ("http://router", "http://other", false),
    ("https://bücher.example", "https://xn--bcher-kva.example", true),
    ("not a url at all", "https://example.com", false),
    ("ftp://example.com", "https://example.com", false),
    ("", "https://example.com", false),
];
```

Plus: `parse_refuses` for `"null"`, `"file:///x"`, `"chrome-extension://abc"`, `"https://example.com/path"`, `"https://user@example.com"`, `"https://"`; `parse_keeps_port_and_lowercases` (`"https://EXAMPLE.com:8443"` → host `example.com`, port 8443); `to_entry_url_omits_default_port` (`https://example.com:443` → `"https://example.com"`, `http://x:8080` → `"http://x:8080"`); `entry_matches_any_url` (two URLs, the second matches → true; empty list → false).

- [ ] **Step 2:** Run `cargo test -p p2pass-core origin`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `origin.rs` with `url::Url` for parsing (it applies IDNA and lower case) and the chosen suffix crate for the registrable domain.
- [ ] **Step 4:** Run `cargo test -p p2pass-core origin`. Expected: PASS, every row.
- [ ] **Step 5:** Commit: `feat(core): the origin match rule of connected apps`.

### Task 3: Schema version 2 and the client API (core)

Design §4.3 (the `clients` table, the migration, leaving a vault), base spec §4.5.

**Files:**
- Create: `crates/core/src/store/schema_v2.sql`, `crates/core/src/clients.rs`
- Modify: `crates/core/src/store/mod.rs` (`SCHEMA_V2`, `SCHEMA_VERSION = 2`, the version match, `VAULT_TABLES`, client functions), `crates/core/src/store/tests.rs`, `crates/core/src/core.rs` (`CoreEvent::ClientsChanged`), `crates/core/src/vault.rs` (`leave_vault` broadcasts `ClientsChanged` after `VaultsChanged`), `crates/core/src/lib.rs`, every exhaustive `match` on `CoreEvent` in the workspace (the compiler lists them; the desktop controller arm does nothing in this task, with a comment that Task 10 refreshes Settings there)

**Interfaces:**
- Produces (`p2pass_core::…`, re-exported at the crate root):
  - `pub struct ClientId(pub [u8; 16])` (`Copy`, `Eq`, `Ord`, `Hash`, `Debug` as 8 hex chars), `to_hex(&self) -> String`, `from_hex(&str) -> Option<ClientId>`
  - `pub enum ClientKind { Browser, Cli }` (stored as `'Browser'` / `'Cli'`)
  - `pub struct ClientToken(Zeroizing<[u8; 32]>)` with `random() -> ClientToken`, `to_hex(&self) -> Zeroizing<String>`, `from_hex(&str) -> Option<ClientToken>` (exactly 64 lower-case hex chars), `Debug` prints `ClientToken(..)`
  - `pub struct ClientInfo { pub id: ClientId, pub kind: ClientKind, pub label: String, pub vaults: BTreeSet<VaultId>, pub created_at: u64 }`
  - `pub const LABEL_LIMIT: usize = 64;`
  - `Core::clients(&self) -> ClientApi<'_>` with:
    - `create(&self, kind: ClientKind, label: &str, vaults: &[VaultId]) -> Result<(ClientId, ClientToken)>` — needs the unlocked state (`Error::Locked`); `Error::Schema` for an empty label or one over `LABEL_LIMIT` bytes; `Error::NotFound` for a vault this session cannot read; stores BLAKE3(token) only
    - `find(&self, token: &ClientToken) -> Result<Option<ClientInfo>>` — works while locked
    - `get(&self, client: ClientId) -> Result<Option<ClientInfo>>` — by id, works while locked (the server's re-check after `ClientsChanged`)
    - `list(&self) -> Result<Vec<ClientInfo>>` — sorted by `created_at`, then id; works while locked
    - `set_vaults(&self, client: ClientId, vaults: &[VaultId]) -> Result<()>` — unlocked; `NotFound` for an unknown client or an unreadable vault
    - `remove(&self, client: ClientId) -> Result<()>` — `NotFound` for an unknown client
    - `create`, `set_vaults` and `remove` broadcast `CoreEvent::ClientsChanged` after the commit
  - `CoreEvent::ClientsChanged` (no fields): a client was created, removed, or its vault set changed, also by a vault leave.
  - `Store` (crate-internal, used by Task 4): `client_vaults_tx(tx: &Transaction, client: ClientId) -> Result<Option<BTreeSet<VaultId>>>` (`None` = no such client).

Every write of a client row runs under the store mutex (`core.store()`), the same mutex as `commit_writes` (Task 4 relies on it).

`schema_v2.sql`:

```sql
-- Migration 2 (PRAGMA user_version 1 -> 2): connected apps (design 2026-11-19 §4.3).
CREATE TABLE clients (
    client_id BLOB PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('Browser', 'Cli')),
    label TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);
CREATE TABLE client_vaults (
    client_id BLOB NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    vault_id BLOB NOT NULL,
    PRIMARY KEY (client_id, vault_id)
);
```

- [ ] **Step 1: Write the failing tests.**
  - `store/tests.rs`: `open_sets_pragmas_and_version` expects `user_version` 2; `reopen_keeps_data_and_newer_database_is_refused` sets `user_version` 3 (not 2); new `version_1_database_migrates_to_2_with_data`: write a v1 database by hand (`Connection::open`, `execute_batch(SCHEMA_V1)`, `PRAGMA user_version = 1`, one `INSERT INTO vaults` row), then `Store::open` → `user_version` 2, the `vaults` row is still there, `clients` and `client_vaults` exist and are empty; new `fresh_database_has_client_tables`.
  - `clients.rs` tests (a core from `testutil` with one vault): `create_find_list_set_remove` (create with the vault → `find` and `get(id)` return it with the vault; `list` has it; `set_vaults(&[])` → empty set; `remove` → `find` is `None`); `create_refuses_long_or_empty_label` (65 bytes → `Schema`; 64 bytes → ok; `""` → `Schema`); `create_needs_unlock` (`Locked`); `find_works_while_locked`; `token_is_stored_hashed` (no `clients` cell equals the token bytes); `unknown_vault_is_refused`; `leave_vault_removes_acl_rows_and_broadcasts` (a client with the vault, `leave_vault` → `find` shows an empty set, and the events have `ClientsChanged`); `client_change_events` (each of create, set, remove sends one `ClientsChanged`).
- [ ] **Step 2:** Run `cargo test -p p2pass-core clients store::tests`. Expected: FAIL.
- [ ] **Step 3:** Implement: migration (`0` → V1 then V2 in one transaction; `1` → V2; `2` → nothing; newer → the existing error); `"client_vaults"` in `VAULT_TABLES` before `"vaults"` (so `delete_vault` clears the ACL rows of the vault and `vault_row_counts` sees them); the store functions; `clients.rs`.
- [ ] **Step 4:** Run `cargo test -p p2pass-core` and `cargo test --workspace`. Expected: PASS (the headless tests open the same store and must still pass).
- [ ] **Step 5:** Commit: `feat(core): schema v2 with the connected-app clients`.

### Task 4: The connected-app operations and the previous password (core)

Design §4.3 ("The password patch", "Writes check the client in the same transaction", "The previous password"), §5 (what each message needs), §7.4 step 3 (the `CheckLogin` rules).

**Files:**
- Create: `crates/core/src/connected.rs`
- Modify: `crates/core/src/entry.rs` (`stamped` becomes `pub(crate)`; new `EntryApi::previous_password`), `crates/core/src/lib.rs`

**Interfaces:**
- Consumes: `origin::{Origin, entry_matches}` (Task 2); `ClientId`, `Store::client_vaults_tx` (Task 3); `Core::commit_write`, `write_entry_record_with`, `open_current`, `stamped`.
- Produces (`p2pass_core::…`):
  - `pub struct LoginItem { pub vault: VaultId, pub vault_name: String, pub entry: EntryId, pub title: String, pub username: String }`
  - `pub struct Credential { pub username: Zeroizing<String>, pub password: Zeroizing<String> }` (no `Debug` of values)
  - `pub enum CheckStatus { Known, New, Changed }`; `pub struct LoginCheck { pub status: CheckStatus, pub items: Vec<LoginItem> }`
  - `pub enum ConnectedError { Locked, Unpaired, NotFound, Refused, Changed, Core(Error) }`, `pub type ConnectedResult<T> = std::result::Result<T, ConnectedError>`; `From<Error>` maps `Locked` → `Locked`, `NotFound` → `NotFound`, else `Core`
  - `pub struct PreviousPassword { pub password: Zeroizing<String>, pub changed_at_ms: u64 }`
  - `Core::connected(&self) -> ConnectedApi<'_>`:
    - `vaults(&self, client: ClientId) -> ConnectedResult<Vec<(VaultId, String)>>` — the client's vaults that this session can read, with names, sorted by name then id
    - `list_matching(&self, client: ClientId, origin: &Origin) -> ConnectedResult<Vec<LoginItem>>`
    - `credential(&self, client: ClientId, vault: VaultId, entry: EntryId, origin: &Origin) -> ConnectedResult<Credential>` — `NotFound` outside the client's vaults or for a non-Login, `Refused` when the entry does not match the origin
    - `open_check(&self, client: ClientId, vault: VaultId, entry: EntryId) -> ConnectedResult<()>` — for `OpenEntry`, no origin: `Ok` for a live Login in the client's vaults, else `NotFound`
    - `search(&self, client: ClientId, query: &str, limit: usize) -> ConnectedResult<(Vec<LoginItem>, bool)>` — Logins only, same text rule as `Core::search` (title, username, URLs; case-insensitive), at most `limit` items, `true` when more exist
    - `check_login(&self, client: ClientId, origin: &Origin, username: &str, password: &str, current_password: Option<&str>) -> ConnectedResult<LoginCheck>`
    - `save_login(&self, client: ClientId, origin: &Origin, vault: VaultId, username: &str, password: &str) -> ConnectedResult<EntryId>`
    - `update_password(&self, client: ClientId, vault: VaultId, entry: EntryId, origin: &Origin, username: &str, password: &str) -> ConnectedResult<()>`
  - `EntryApi::previous_password(&self, vault: VaultId, entry: EntryId) -> Result<Option<PreviousPassword>>`

Rules:
- Every method returns `Unpaired` when the client does not exist, `Locked` when locked, and reads only vaults in the client's set. Items are sorted by title (case-insensitive), then vault name, then entry id. Only non-deleted Logins take part.
- `check_login`: the candidates are `list_matching`'s entries with their current passwords (decrypted with `EntryApi::get` logic). Usernames are compared exactly after `trim()` of the captured value (stored values as they are). The decision is design §7.4 step 3, in this order: with a non-empty username → set S = candidates with that username; `Known` if some member of S has `password`; else `Changed{S}` if S is not empty; else `New`. With an empty username and `Some(current)` → S = candidates whose password equals `current`; `Changed{S}` if not empty; else `Known` if any candidate has `password`; else `New`. With an empty username and `None` → `Known` if any candidate has `password`; else `New`. `items` is S for `Changed`, else empty.
- **How a write refuses** (`save_login`, `update_password`): call `Core::commit_writes` with a closure that returns `Ok((outcome, rows))`, where `outcome: ConnectedResult<T>`. Every check runs first; a refusal returns `Ok((Err(refusal), Vec::new()))` before anything is written, so the transaction commits nothing; `write_entry_record_with` runs only after every check passed and then returns its one row. A core `Err` (a store error) rolls back as today.
- `save_login` writes `Entry::new(EntryBody::Login(Login { title: origin.host(), username, password, urls: vec![origin.to_entry_url()], totp_secret: None, notes: "" }))` with `folder: None`. Inside the closure, first `Store::client_vaults_tx(tx, client)`: `None` → `Unpaired`; vault not in the set → `NotFound`. Broadcast `EntriesChanged` after the commit.
- `update_password`: one `commit_writes` as above (the read pattern of `EntryApi::delete`): client check as above; `open_current` of the entry's history; not a live Login → `NotFound`; `!entry_matches(&login.urls, origin)` → `Refused`; `login.username != username` → `Changed`; else write the same entry with only `password` replaced, through `stamped` and `write_entry_record_with`. A failed check writes nothing (the transaction rolls back). Broadcast `EntriesChanged`.
- `previous_password`: the entry's records, newest first by `(version, seq)` (the order of `open_current`), the ones that open (`ingest::usable`) and are live Logins; v0 is the current one. The first vᵢ (i ≥ 1) with `password != v0.password` gives `password = vᵢ.password` and `changed_at_ms = vᵢ₋₁.updated_at`. None differs, or the entry is not a Login → `Ok(None)`. Records that do not open are skipped.

- [ ] **Step 1: Write the failing tests** in `connected.rs` `mod tests` (core from `testutil`, two vaults A and B, a client with only A):
  - `list_matching_uses_client_vaults_and_origin` (Logins for `https://a.example` in A and B → only A's; a Secret with a URL is never listed; a deleted Login is not)
  - `credential_refused_for_other_origin` (listed for `https://a.example`, asked for `https://b.example` → `Refused`; asked in B → `NotFound`)
  - `open_check_needs_client_vault` (a Login in A → `Ok`; in B → `NotFound`; a deleted Login → `NotFound`)
  - `refused_write_commits_nothing` (an `update_password` refused with `Refused` leaves `Store` record count and the HLC clock row unchanged)
  - `unknown_client_is_unpaired` (each method)
  - `locked_core_gives_locked`
  - `search_logins_only_with_limit` (60 matching Logins, limit 50 → 50 items and `true`; a Secret whose title matches is absent)
  - `check_login_cases`: (a) username + same password → `Known`; (b) username + other password → `Changed` with that entry; (c) `Alice` vs stored `alice` → `New`; (d) empty username, current password of entry X, new password already on entry Y → `Changed{[X]}`; (e) empty username, no current, password of some entry → `Known`; (f) empty username, unknown password → `New`; (g) captured `" alice "` equals stored `alice` → treated as `alice`
  - `save_login_writes_the_login` (title `a.example`, urls `["https://a.example"]`, no TOTP, empty notes, no folder; an `http://x:8080` origin stores `"http://x:8080"`)
  - `save_after_client_removed_writes_nothing` and `save_after_vault_removed_from_set_writes_nothing` (remove between the check of the server and the call: call `remove` first, then `save_login` → `Unpaired` / `NotFound`, record count unchanged)
  - `update_password_rules` (match → only the password changed, title/urls/notes equal; other origin → `Refused`; other username → `Changed`; deleted entry → `NotFound`; each refusal leaves the record count unchanged)
  - `update_after_concurrent_edit_uses_current_version` (edit the title through `EntryApi::save`, then `update_password` → the new title is kept)
  - in `entry.rs` tests: `previous_password_cases` (one version → `None`; password changed once → the old one and the change time; changed twice → the second newest; only the title changed after a password change → still the password before the change; a Card → `None`)
- [ ] **Step 2:** Run `cargo test -p p2pass-core connected entry::tests::previous_password`. Expected: FAIL.
- [ ] **Step 3:** Implement `connected.rs` and `previous_password`.
- [ ] **Step 4:** Run `cargo test -p p2pass-core`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(core): connected-app reads, writes and the previous password`.

### Task 5: The desktop socket server: protocol, auth, pairing, pushes

Design §4.2, §5 (table and pushes), §7.1. The entry messages come in Task 6. In this task the dispatch covers every message type of §5: the Task 6 messages answer `NotFound` until then (no `todo!`), so that the schema tests cover every type now.

**Files:**
- Create: `apps/desktop/src/connect/mod.rs`, `connect/proto.rs`, `connect/server.rs`, `connect/pairing.rs`, `apps/desktop/tests/connect.rs`
- Modify: `apps/desktop/Cargo.toml` (dependencies `serde` with `derive` and `serde_json` at the workspace's versions, `1.0.229` and `1.0.154`; tokio features `net` and `io-util` added; dev-dependency tokio feature `test-util` for the paused clock), `apps/desktop/src/lib.rs` (`pub mod connect;`), `apps/desktop/src/core_api.rs` and `scripts/check.sh` (allowlist: `ipc::(read_frame|write_frame|MAX_FRAME|HexSecret)`, `origin::Origin`, `ClientApi`, `ClientId`, `ClientKind`, `ClientToken`, `ClientInfo`, `LABEL_LIMIT`, `ConnectedApi`, `ConnectedError`, `LoginItem`, `LoginCheck`, `CheckStatus`, `Credential`, `PreviousPassword`)

**Interfaces:**
- Consumes: `ipc` (Task 1), `Origin` (Task 2), `ClientApi` (Task 3), `ConnectedApi` (Task 4).
- Produces:
  - `pub trait ConnectUi: Send + Sync + 'static { fn ask_pairing(&self, id: PairingId, label: String, reply: PairingReply); fn close_pairing(&self, id: PairingId); fn show_app(&self); fn open_entry(&self, vault: VaultId, entry: EntryId); }`
  - `pub struct PairingId(pub u64)`; `pub struct PairingReply` with `pub fn allow(self, vaults: Vec<VaultId>)` and `pub fn deny(self)` (a `tokio::sync::oneshot` inside; a reply whose request is gone does nothing)
  - `pub fn start(core: Core, ui: Arc<dyn ConnectUi>, rt: &tokio::runtime::Handle, socket: &Path) -> io::Result<ConnectServer>`; `ConnectServer` stops the listener and its connections on drop
  - Constants in `connect/mod.rs`: `MAX_CONNECTIONS = 16`, `MAX_OPEN_REQUESTS = 8`, `PAIRING_TIMEOUT = 120 s`, `SEARCH_LIMIT = 50`
  - `proto.rs`: `Request` (serde `tag = "type"`, `deny_unknown_fields`, every variant of the design §5 table with the field names there: `request_id: u64`, `token: Token` where `Token` deserializes from 64 lower-case hex chars into `ClientToken`, ids as lower-case hex, `origin: String`, passwords `HexSecret`, `current_password: Option<HexSecret>`, `ShowApp { request_id, token: Option<Token> }`, `Cancel { request_id, target_request_id }`); `Answer` (serde `tag = "type"`, with `request_id`) and `Push` (`Locked`, `Unlocked`, `AclChanged`, `Unpaired`, no `request_id`); `Item { vault_id, vault_name, entry_id, title, username, secure: Option<bool> }` serialized without `secure` when `None`

Behavior:
- `start`: removes a stale socket file, binds, sets mode 0600, accepts on `rt`. A 17th connection is closed at once. Each connection: a reader task (frames → `Request`; a parse failure → `ProtocolError` then close), a writer task fed by one channel so answers and pushes go out in the order they were made, at most 8 open requests (a 9th → `Busy`), `Cancel` drops the target's answer.
- Auth: every request except `Pair`, `Cancel` and a `ShowApp` without a token looks up the token with `clients().find` on the blocking pool; unknown → `Unpaired`; kind `Cli` → `ProtocolError` and close. The connection remembers its client id after the first good token.
- `Pair`: locked → `Locked`; a pairing dialog already open (any connection) → `Busy`; else `ui.ask_pairing(id, label, reply)`, then wait for the reply, the connection's close or `PAIRING_TIMEOUT` (→ `ui.close_pairing(id)`, `Denied`). Allow → `clients().create(Browser, label, &vaults)` only if the connection is still open; send `Paired`; if the send fails, `clients().remove` that client. Label rules: empty or over 64 bytes → `ProtocolError`.
- `Status`: `connected().vaults(client)` → `Status{locked: false, vaults}`; locked → `Status{locked: true, vaults: []}`.
- Pushes: one task reads `core.events()`: `Locked` / `Unlocked` → that push to every connection; `ClientsChanged` → for each connection with a client, `clients().get(id)`: gone → `Unpaired` push and close; vault set changed → `AclChanged`. `RecvError::Lagged` → push the current lock state and `AclChanged` to all.
- `ShowApp` → `ui.show_app()`, `Done`; with an unknown token → `Unpaired`.
- No log line has a frame body, a token or a password.

- [ ] **Step 1: Write the failing tests** in `apps/desktop/tests/connect.rs` (a test core with `KeyStore::Memory` and `KdfParams::TEST` in a temp dir, as `tests/controller.rs` builds one; a `FakeUi` that records calls and keeps the `PairingReply`; a client helper that speaks the framing over `tokio::net::UnixStream`):
  - `socket_mode_is_0600` and `stale_socket_is_replaced`
  - `pair_allow_returns_token_and_creates_client` (fake allows with vault A → `Paired`, `clients().list()` has one Browser client with A)
  - `pair_deny_and_timeout` (deny → `Denied`; with a paused tokio clock, 120 s → `Denied` and `close_pairing` called)
  - `pair_while_locked_is_locked` and `second_pair_is_busy`
  - `closed_connection_closes_dialog_and_late_allow_adds_nothing`
  - `unknown_token_is_unpaired` and `cli_token_is_refused`
  - `status_unlocked_and_locked`
  - `malformed_oversize_unknown_field_and_unknown_type_close` (each → `ProtocolError` or a closed socket, then EOF)
  - `password_with_json_escape_is_refused` (a `CheckLogin` whose password is `"a"` → `ProtocolError`)
  - `ninth_open_request_is_busy` (with a test seam `connect::testing::delay_handlers(Duration)` behind the desktop's existing `test-seams` feature, send 9 `Status` requests without waiting → the 9th gets `Busy`)
  - `seventeenth_connection_is_closed`
  - `pushes_locked_unlocked_aclchanged_unpaired` (lock the core → `Locked`; unlock → `Unlocked`; `set_vaults` → `AclChanged`; `remove` → `Unpaired` then EOF)
  - `show_app_without_token_works`
- [ ] **Step 2:** Run `cargo test -p p2pass-desktop --test connect`. Expected: FAIL.
- [ ] **Step 3:** Implement `connect/`.
- [ ] **Step 4:** Run `cargo test -p p2pass-desktop --test connect` and `scripts/check.sh`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(desktop): the connected-app socket server with pairing and pushes`.

### Task 6: The desktop server's entry messages

Design §4.2 ("Answers check again"), §5, §6.2, §7.3, §7.4.

**Files:**
- Create: `apps/desktop/src/connect/handlers.rs`
- Modify: `connect/server.rs` (dispatch to the handlers), `apps/desktop/tests/connect.rs`

**Interfaces:**
- Consumes: `ConnectedApi` (Task 4), the server of Task 5.
- Produces: the answers of the design §5 table for `ListMatching`, `GetCredential`, `PopupSearch`, `CheckLogin`, `SaveCredential`, `UpdatePassword`, `OpenEntry`.

Behavior:
- Each handler parses `origin` with `Origin::parse` (failure → `Refused`), runs the core call on the blocking pool, and maps `ConnectedError` to the answer type (`Locked`, `Unpaired`, `NotFound`, `Refused`, `Changed`; `Core(_)` → `NotFound`, logged without values).
- `Matches` and `LoginCheck` items get `secure: Some(origin.is_secure())`; `SearchResults` items get `None`.
- `PopupSearch`: `search(client, query, SEARCH_LIMIT)`; then drop items from the end while the serialized frame is over 1 MiB, and set `truncated` when any were dropped or core said more exist.
- Before it sends `Status`, `Matches`, `Credential`, `SearchResults` or `LoginCheck`, the handler checks again on the blocking pool that the client exists, each vault of the answer is in its set and the core is unlocked; otherwise it sends `Unpaired`, `NotFound` or `Locked` (for `Status`: the locked answer).
- `OpenEntry`: `connected().open_check(client, vault, entry)` (`NotFound` otherwise); then `ui.open_entry(vault, entry)`, `Done`.

- [ ] **Step 1: Write the failing tests** in `tests/connect.rs` (a paired client with vault A; B is not in its set):
  - `list_matching_answers_items_with_secure` (an `https` and an `http` origin)
  - `credential_listed_for_a_refused_for_b` (base spec §12)
  - `credential_hex_roundtrip` (a password with `"`, `\`, `é` and an emoji comes back as hex that decodes to it)
  - `entry_of_other_vault_is_not_found` (GetCredential, OpenEntry, UpdatePassword)
  - `search_truncates_at_one_mib` (50 Logins with 512-byte titles and 512-byte usernames still fit; 50 with titles that push the frame over 1 MiB → fewer items and `truncated: true`)
  - `check_login_each_status` (the cases a, b, d, f of Task 4 through the socket)
  - `save_then_list` and `update_then_previous_password` (after `UpdatePassword`, `EntryApi::previous_password` gives the old one)
  - `answer_after_acl_change_is_not_found` and `answer_after_lock_is_locked` (with a test seam that runs a hook after the core call and before the re-check: remove the vault from the set or lock there)
  - `open_entry_calls_ui`
- [ ] **Step 2:** Run `cargo test -p p2pass-desktop --test connect`. Expected: the new tests FAIL.
- [ ] **Step 3:** Implement `handlers.rs`.
- [ ] **Step 4:** Run `cargo test -p p2pass-desktop --test connect`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(desktop): the connected-app entry messages`.

### Task 7: The extension scaffold, the fixed id and the shared protocol

Design §5, §9.

**Files:**
- Create: `apps/extension/package.json`, `package-lock.json`, `tsconfig.json`, `build.mjs`, `src/manifest.json`, `src/shared/protocol.ts`, `src/shared/hex.ts`, `scripts/extension-id.mjs`, `test/unit/hex.test.ts`, `test/unit/protocol.test.ts`, `apps/extension/.gitignore` (`node_modules/`, `dist/`)
- Modify: `scripts/check.sh` (an extension block after the Rust checks), root `.gitignore` if it lists build output

**Interfaces:**
- Produces:
  - `npm run build` → `apps/extension/dist/` with `manifest.json`, `background.js`, `content.js`, `popup.html`, `popup.js`, `popup.css` (entry points `src/background/main.ts`, `src/content/main.ts`, `src/popup/main.ts`; empty stubs in this task); `npm run typecheck` (`tsc --noEmit`); `npm test` (`node --test "test/unit/*.test.ts"`, Node 26 runs TypeScript with type stripping).
  - The manifest: `manifest_version: 3`, `name: "p2pass"`, `key` (a new RSA-2048 public key, base64 DER; the private key is not kept), `minimum_chrome_version`, `permissions: ["nativeMessaging", "storage", "alarms"]`, `background: { service_worker: "background.js", type: "module" }`, `action: { default_popup: "popup.html" }`, `content_scripts: [{ matches: ["http://*/*", "https://*/*"], js: ["content.js"], all_frames: true, run_at: "document_idle" }]`, `commands: { _execute_action: { suggested_key: { mac: "Command+Shift+L", default: "Ctrl+Shift+L" } } }`, no `externally_connectable`, no `web_accessible_resources`.
  - `node scripts/extension-id.mjs` prints the id (SHA-256 of the DER key, first 32 hex digits, each digit `0-f` mapped to `a-p`); the task report states it; Tasks 8 and 9 use it as `EXTENSION_ID`.
  - `src/shared/hex.ts`: `toHex(text: string): string` (UTF-8 bytes, lower case), `fromHex(hex: string): string | null`.
  - `src/shared/protocol.ts`: TypeScript types for every request, answer and push of the design §5, a `HOST_NAME = "dk.fremvaerk.p2pass"` constant, and `parseInbound(value: unknown): Inbound | null` that accepts only the answer and push shapes of §5.
- `tsconfig.json`: `strict`, `noEmit`, `erasableSyntaxOnly`, `allowImportingTsExtensions`, `verbatimModuleSyntax`, `lib: ["ES2023", "DOM"]`, `types: ["chrome"]` (dev dependency `@types/chrome`). Imports between source files use the `.ts` extension, so `node --test` runs the unit tests without a build.
- Dev dependencies (exact versions, each released at least two weeks before the task): `typescript`, `esbuild`, `@types/chrome`, `@playwright/test`. No other package.
- `scripts/check.sh` block: `(cd apps/extension && npm ci --ignore-scripts && npm run typecheck && npm test && npm run build)`.

- [ ] **Step 1: Write the failing tests:** `hex.test.ts` (`toHex("é\"\\😀")` round-trips; `fromHex("ABCD")`, `fromHex("abc")` and invalid UTF-8 `fromHex("ff")` give `null`); `protocol.test.ts` (`parseInbound` accepts `{type:"Locked"}` as a push and `{type:"Locked", request_id: 3}` as an answer; refuses an unknown type, a `Credential` without `password`, and a non-object).
- [ ] **Step 2:** Run `cd apps/extension && npm test`. Expected: FAIL.
- [ ] **Step 3:** Implement the scaffold, the key, `hex.ts`, `protocol.ts`, the stubs and the `check.sh` block.
- [ ] **Step 4:** Run `npm run typecheck && npm test && npm run build`, then `scripts/check.sh`. Expected: PASS; `dist/manifest.json` has the `key`.
- [ ] **Step 5:** Commit: `feat(extension): the MV3 scaffold, the fixed id and the protocol types`.

### Task 8: The native host and the bundle

Design §4.1.

**Files:**
- Create: `apps/native-host/Cargo.toml` (`p2pass-native-host`, `publish = false`, dependency `libc` only, at the workspace's version), `apps/native-host/src/main.rs`, `apps/native-host/src/host.rs`
- Modify: root `Cargo.toml` (`members` += `"apps/native-host"`), `apps/desktop/bundle/make-app.sh`

**Interfaces:**
- Consumes: `EXTENSION_ID` (Task 7 report).
- Produces: the binary `p2pass-native-host`; in `host.rs`: `pub const EXTENSION_ID: &str`, `pub const BUNDLE_ID: &str = "dk.fremvaerk.p2pass.desktop"`, `pub const MAX_FRAME: usize = 1 << 20`, `pub fn check_caller(args: &[String]) -> Result<(), HostError>`, `pub fn check_socket_dir(dir: &Path, uid: u32) -> Result<(), HostError>`, `pub fn connect_or_launch(socket: &Path, launch: &mut dyn FnMut() -> io::Result<()>, wait: Duration) -> Result<UnixStream, HostError>`, `pub fn forward(chrome_in: impl Read + Send, chrome_out: impl Write + Send, socket: UnixStream) -> Result<(), HostError>`.

Behavior: `main` reads `HOME`, checks the caller argument (`args[1] == "chrome-extension://<EXTENSION_ID>/"`), checks the data directory (owner = `geteuid()`, mode exactly 0700), connects (`launch` = `/usr/bin/open -g -b dk.fremvaerk.p2pass.desktop`, called at most once, then a connect every 200 ms for up to 10 s), then `forward`: two threads, each reads a 4-byte native-endian length, refuses a length over `MAX_FRAME` (both sides close), copies the body verbatim, flushes. It returns when either side ends. Errors go to stderr as one short line without frame content; the exit code is 1.

`make-app.sh`: build with `cargo build --release -p p2pass-desktop -p p2pass-native-host --message-format=json-render-diagnostics`, take both executables from the `compiler-artifact` messages, copy the host to `Contents/MacOS/p2pass-native-host`; with `--sign`, sign the host first (`codesign --force --options runtime --sign "$identity"`), then the app as today; `codesign --verify --strict --deep` at the end.

- [ ] **Step 1: Write the failing tests** in `host.rs` `mod tests`: `caller_must_be_the_extension` (right origin ok; another id, a missing argument, `chrome-extension://<id>` without the slash → error); `socket_dir_mode_and_owner` (0700 own → ok; 0755 → error; another uid → error); `connect_launches_once_then_retries` (no listener at first, `launch` binds a `UnixListener` on a thread after 300 ms → connect succeeds, `launch` called once); `connect_gives_up_after_wait` (wait 500 ms, never bound → error); `forward_copies_both_ways_verbatim` (two frames each way through a `UnixStream::pair`, bytes equal); `oversize_frame_closes` (a length of `MAX_FRAME + 1` → `forward` returns, the socket is closed); `extension_id_matches_manifest` (reads `../extension/src/manifest.json` with `include_str!`, computes the id from `key` with a small SHA-256 from a dev-dependency (`sha2`, workspace version) and a base64 decoder (`data-encoding`, workspace version), and compares).
- [ ] **Step 2:** Run `cargo test -p p2pass-native-host`. Expected: FAIL.
- [ ] **Step 3:** Implement the host and the `make-app.sh` change.
- [ ] **Step 4:** Run `cargo test -p p2pass-native-host`, `cargo clippy --workspace --all-targets -- -D warnings`, and `apps/desktop/bundle/make-app.sh` (unsigned). Expected: PASS; `p2pass.app/Contents/MacOS/p2pass-native-host` exists, and a run with no argument exits 1 with one stderr line.
- [ ] **Step 5:** Commit: `feat(native-host): the Chrome native messaging host in the app bundle`.

### Task 9: The pairing dialog, Show app, Open entry and the server start (desktop)

Design §4.1 (the host manifest), §4.2 (start order), §7.1, §8 (pairing dialog, Open in p2pass, Show app).

**Files:**
- Create: `apps/desktop/src/connect/host_manifest.rs`, `apps/desktop/src/bridge/connect.rs`, `apps/desktop/src/controller/connected.rs`, `apps/desktop/ui/pairing.slint`
- Modify: `apps/desktop/src/main.rs`, `apps/desktop/src/bridge/mod.rs`, `apps/desktop/src/bridge/tray.rs` (a `pub(crate)` way to show and activate the window with no display, for the bridge's `ConnectUi`), `apps/desktop/src/controller/mod.rs` (`Modal::Pairing`, re-exports), `apps/desktop/ui/app.slint` or `main.slint` (the pairing modal), `apps/desktop/tests/controller.rs`, `apps/desktop/tests/snapshots.rs` and new golden PNGs

**Interfaces:**
- Consumes: `connect::{start, ConnectUi, PairingId, PairingReply}` (Task 5), `EXTENSION_ID` (Task 7).
- Produces:
  - `host_manifest::write_if_needed(exe: &Path, home: &Path) -> io::Result<bool>`: writes `dk.fremvaerk.p2pass.json` (`{"name":"dk.fremvaerk.p2pass","description":"p2pass","path":"<abs host path>","type":"stdio","allowed_origins":["chrome-extension://<EXTENSION_ID>/"]}`) only when `exe` is `…/<name>.app/Contents/MacOS/p2pass-desktop`, the host file exists next to it, `<home>/Library/Application Support/Google/Chrome` exists, and the content differs; creates `NativeMessagingHosts` if missing; returns whether it wrote.
  - Controller (`controller/connected.rs`): `Modal::Pairing { id: PairingId, label: String, ticked: BTreeSet<VaultId> }` (the `PairingReply` lives in a side field of the controller, not in the `Modal`); `open_pairing(&mut self, id, label, reply) -> Vec<Followup>`, `toggle_pairing_vault(&mut self, vault)`, `answer_pairing(&mut self, allow: bool)`, `close_pairing(&mut self, id)`; `pairing_vm(&self) -> Option<PairingVm { title, text, vaults: Vec<(VaultId, String, bool)> }>` with the exact texts; `open_entry(&mut self, vault, entry) -> Vec<Followup>` (selects the vault and the entry as a list click does).
  - `PairingReply::for_test() -> (PairingReply, tokio::sync::oneshot::Receiver<Option<Vec<VaultId>>>)` behind the `test-seams` feature (Task 5's type; add it there if Task 5 did not).
- `main.rs`: after `bridge::install` and before the event loop: `connect::start(core.clone(), Arc::new(bridge::connect::BridgeConnectUi::new(&app, &ctl, &rt)), rt.tokio(), &data.join("ext.sock"))`. Keep the `ConnectServer` until the quit sequence and drop it there before `node.shutdown()`. If `start` fails (a bind error), print one stderr line and start the app without the server. Run `host_manifest::write_if_needed` on the blocking pool; an error is one stderr line. `BridgeConnectUi`: `ask_pairing` posts to the UI thread and calls `open_pairing`, then shows and activates the window; `close_pairing` posts `close_pairing`; `show_app` shows and activates; `open_entry` calls the controller, then shows and activates.

- [ ] **Step 1: Write the failing tests:**
  - `host_manifest.rs` unit tests: `writes_only_from_a_bundle` (an exe under `target/release` → no write); `writes_and_skips_when_equal` (temp HOME with `Library/Application Support/Google/Chrome`, a fake bundle with both binaries → `true`, second call `false`, the JSON has the exact keys and `allowed_origins`); `no_chrome_dir_no_write`.
  - `tests/controller.rs`: `pairing_modal_allow_sends_ticked_vaults` (open with `PairingReply::for_test()`, tick A, allow → the receiver gets `Some([A])`); `pairing_deny_and_close` (deny → `None`; `close_pairing(id)` removes the modal and sends nothing); `pairing_texts_exact`; `open_entry_selects_entry`.
  - `tests/snapshots.rs`: `pairing_modal-light/dark` (golden PNGs created on the first run as the harness does for new cases; inspect them).
- [ ] **Step 2:** Run `cargo test -p p2pass-desktop`. Expected: the new tests FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `cargo test -p p2pass-desktop` and `scripts/check.sh`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(desktop): the pairing dialog and the connected-app server start`.

### Task 10: Settings › Connected apps (desktop)

Design §8 (Settings, Connected apps), ADR 0014.

**Files:**
- Modify: `apps/desktop/src/controller/connected.rs`, `apps/desktop/src/controller/settings.rs` (`SettingsSection::ConnectedApps`, label `Connected apps`), `apps/desktop/src/controller/mod.rs` (the `CoreEvent::ClientsChanged` arm, `ConfirmAction::RemoveClient`), `apps/desktop/ui/settings.slint`, `apps/desktop/src/bridge/mod.rs`, `apps/desktop/tests/controller.rs`, `apps/desktop/tests/snapshots.rs` and new golden PNGs

**Interfaces:**
- Consumes: `ClientApi` (Task 3), `controller/connected.rs` (Task 9).
- Produces: `SettingsSection::ConnectedApps`; `ConnectedAppsVm { rows: Vec<ClientRowVm { id: ClientId, label: String, vaults: Vec<(VaultId, String, bool)> }> }`, read through `dispatch_blocking` (`clients().list()`) when the section opens and on `CoreEvent::ClientsChanged` while it is open; a vault toggle calls `clients().set_vaults` through `dispatch_blocking`; `Remove…` opens `Modal::Confirm` with `ConfirmAction::RemoveClient(ClientId)` and the exact text, and its confirm calls `clients().remove`. With no client, the section shows one line: `No browser is connected.` (designer's call for the empty state).

- [ ] **Step 1: Write the failing tests** in `tests/controller.rs`: `connected_apps_section_lists_and_toggles` (one client → one row with its vault ticked; toggle B → `clients().list()` shows A and B); `remove_client_confirms_then_removes`; `clients_changed_refreshes_open_section` (a client created through core while the section is open → a new row); `empty_section_text`. Snapshots `settings_connected_apps-light/dark`.
- [ ] **Step 2:** Run `cargo test -p p2pass-desktop connected_apps`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `cargo test -p p2pass-desktop` and `scripts/check.sh`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(desktop): Settings Connected apps`.

### Task 11: The "Previous password" row

Design G7, §8.

**Files:**
- Modify: `apps/desktop/src/controller/detail.rs` (the row and its reveal/copy), `apps/desktop/src/controller/copy.rs` if the copy path needs the new field, `apps/desktop/ui/detail.slint`, `apps/desktop/tests/controller.rs`, `apps/desktop/tests/snapshots.rs`, golden PNGs

**Interfaces:**
- Consumes: `EntryApi::previous_password` (Task 4).
- Produces: in a Login's `DetailVm.rows`, after the password row, a `FieldRow { field: "previous_password", label: "Previous password", value: MASK, concealed: true, copyable: true, .. }` with a second line `Changed <sync_time_text(changed_at)>` (a new optional `FieldRow` member `note: Option<String>`, empty for other rows); no row when the read gives `None`. The read runs with the detail read (`dispatch_blocking`), never on the UI thread. Reveal and copy use the existing reveal and copy rules (R53 generation, the 90 s clipboard clear) with the value from `previous_password`.

- [ ] **Step 1: Write the failing tests** in `tests/controller.rs`: `previous_password_row_after_change` (save a Login, change its password, select it → the row with `MASK` and the note); `no_previous_password_row_for_new_login`; `reveal_and_copy_previous_password` (reveal → the old password; copy → the memory clipboard has it; another selection hides it); `previous_password_not_for_card`. Snapshot `detail_previous_password-light/dark`.
- [ ] **Step 2:** Run `cargo test -p p2pass-desktop previous_password`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run `cargo test -p p2pass-desktop`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(desktop): the previous password in the Login detail`.

### Task 12: The background: contexts, the port, epochs, the frame registry and the popup API

Design §6.1, §7.1–§7.3, §7.5, §9 (the token's storage).

**Files:**
- Create: `apps/extension/src/background/contexts.ts`, `port.ts`, `registry.ts`, `token.ts`, `api.ts`, `main.ts`; `apps/extension/src/shared/internal.ts` (the internal message types between content, popup and background); `test/unit/contexts.test.ts`, `port.test.ts`, `registry.test.ts`, `api.test.ts`

**Interfaces:**
- Consumes: `protocol.ts`, `hex.ts` (Task 7).
- Produces:
  - `contexts.ts`: `classifySender(sender: chrome.runtime.MessageSender, ownId: string, popupUrl: string): "content" | "popup" | null` and `allowed(kind: "content" | "popup", type: string): boolean`. Content: `sender.id === ownId`, `sender.tab` present, `sender.documentId` present, `sender.origin` is `http:` or `https:` and not `"null"`, and `sender.url` is not an extension URL. Popup: `sender.id === ownId` and `sender.url` starts with `popupUrl`. Content may send only `RegisterFrame`, `PageState`, `Captured`; everything else is popup-only.
  - `port.ts`: `class HostPort { constructor(connect: () => chrome.runtime.Port); request(msg): Promise<Answer>; onPush(fn); get epoch(): number; get isOpen(): boolean; get locked(): boolean | null; close() }` — assigns `request_id`s, rejects every open request with `Disconnected` when the port closes, increases the epoch on `Locked`, `AclChanged`, `Unpaired` pushes and on close, and drops an answer whose request started in an older epoch (it rejects with `Stale`). Opens the port only on the first `request` after a close. `isOpen` and `locked` only read (they never open the port): `locked` comes from the latest `Status` answer and `Locked`/`Unlocked` push, `null` before the first and after a close (Task 14 uses both).
  - `registry.ts`: `class FrameRegistry { probe(tabId): Promise<FrameRef[]>; register(sender); forgetDocument(documentId) }` with `FrameRef = { tabId, frameId, documentId, origin, top: boolean }`. `probe` clears the tab's entries, sends `{type: "Probe"}` with `chrome.tabs.sendMessage(tabId, …)`, and collects the `RegisterFrame` messages that arrive within 300 ms (designer's room: the builder may use a shorter or longer wait with a reason).
  - `token.ts`: `initTokenStorage(): Promise<void>` (calls `chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })` first; if Chrome refuses it for `local`, stop and report: the design wants another place then), `getToken()`, `setToken()`, `clearToken()`.
  - `api.ts`: the popup-facing handlers: `state(targetTab)` → `{ kind: "not-running" | "not-paired" | "pairing" | "locked" | "no-vaults" | "ready", sites: Site[], pending?: PendingView }` where `Site = { origin, frameRef id, secure, accounts: Account[] }` and `Account = { ref: string, title, username, vaultName }` (a `ref` is an opaque id the background maps to `{vault_id, entry_id, frame snapshot}`; no password, no origin chosen by the popup); `fill(ref)`; `search(query)` → `{ results: (Account & { fillable: boolean, secure?: boolean })[], truncated }`; `pair(label)`; `openEntry(ref)`; `showApp()`.
  - **Pairing without the popup**: the pairing dialog activates p2pass, so Chrome closes the popup before `Paired` arrives. `pair(label)` returns as soon as `Pair` is sent; the background itself waits for the answer (the open port keeps the worker alive), stores the token on `Paired` and forgets the wait on `Denied`, `Busy` or a close. While it waits, `state` gives `kind: "pairing"` (the popup shows `Confirm in p2pass`). A probe that finds no frame, or fails (a `chrome:` page, the PDF viewer, `about:blank`, where `chrome.tabs.sendMessage` has no receiver), gives `sites: []` and no error; the extension needs no `tabs` permission for this.
  - The target tab: the popup sends the id from its own URL query `popup.html?tab=<id>` when present (tests use it; a web page cannot open the popup page, which is not a web-accessible resource), else the id of `chrome.tabs.query({ active: true, currentWindow: true })`.
  - `fill(ref)`: takes the snapshot `{tabId, frameId, documentId, origin}` at the call, sends `GetCredential` with that origin, and delivers `{type: "Fill", username, password}` with `chrome.tabs.sendMessage(tabId, msg, { frameId, documentId })` only; a rejection (no receiver) is dropped silently.

- [ ] **Step 1: Write the failing tests** (`node --test`, with small fakes of `chrome.runtime.Port`, `chrome.tabs.sendMessage` and `chrome.storage`):
  - `contexts.test.ts`: content from an `https` frame with `documentId` → `"content"`; missing `documentId` → `null`; origin `"null"` → `null`; a `file:` origin → `null`; another extension id → `null`; popup URL → `"popup"`; `allowed("content", "Fill")`, `allowed("content", "PopupSearch")`, `allowed("content", "Pair")` are false; `allowed("content", "Captured")` true.
  - `port.test.ts`: request ids are unique; an answer routes to its request; a close rejects open requests with `Disconnected`; an answer after a `Locked` push rejects with `Stale`; a push without `request_id` goes to `onPush`; the port reopens on the next request after a close.
  - `registry.test.ts`: probe collects frames registered in time and ignores late ones; a second probe starts empty; `forgetDocument` removes it.
  - `api.test.ts`: `pair_answer_after_popup_closed_stores_token` (send `Pair`, the popup side goes away, the fake port answers `Paired` → the token is stored, and the next `state` is not `not-paired`); `state` during the wait → `pairing`; `state` for each `kind` (no token → `not-paired`; `Status{locked:true}` → `locked`; empty vaults → `no-vaults`; port closes with no frame → `not-running`); a probe whose `sendMessage` rejects → `sites: []` and kind `ready`; `fill` sends `GetCredential` with the snapshot origin and delivers with `{frameId, documentId}`; the popup-facing results never contain a `password` key (a deep key scan); `Unpaired` clears the token; `initTokenStorage` runs before any token read.
- [ ] **Step 2:** Run `npm test`. Expected: FAIL.
- [ ] **Step 3:** Implement; `main.ts` wires `chrome.runtime.onMessage` through `classifySender` and `allowed` (a refused message gets no answer and no log of its content).
- [ ] **Step 4:** Run `npm run typecheck && npm test && npm run build`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(extension): the background service worker for pairing, fill and search`.

### Task 13: The content script: detection, fill, capture and page state

Design §6.1 (register, probe), §7.2 step 3 (fill), §7.4 step 1 (capture), §7.4 step 2 (`PageState`).

**Files:**
- Create: `apps/extension/src/content/detect.ts`, `fill.ts`, `capture.ts`, `pagestate.ts`, `main.ts`; fixtures `apps/extension/test/e2e/site/{login.html, two-step-user.html, two-step-pass.html, change.html, change-nouser.html, controlled.html, late-form.html, iframe-outer.html, iframe-inner.html, spa-hide.html, error-reload.html, success.html}` (static HTML with small inline scripts); `test/e2e/content.spec.ts`; the Playwright config `playwright.config.ts` and a fixture server `test/e2e/server.ts` (HTTPS on `a.example`, `b.example`, HTTP on `h.example`, through `--host-resolver-rules="MAP *.example 127.0.0.1"` and a test certificate made at test start with `openssl`; Chromium gets `--ignore-certificate-errors` for these hosts only through the test context)

**Interfaces:**
- Consumes: internal message types (Task 12).
- Produces:
  - `detect.ts`: `findLoginForm(root: Document): LoginForm | null` with `LoginForm = { username?: HTMLInputElement, passwords: HTMLInputElement[], container: Element }`; a password field counts only when visible (non-zero box, not `hidden`, not `display:none`/`visibility:hidden`); the username rule of design §7.4 step 1.
  - `fill.ts`: `fillForm(form: LoginForm, username: string, password: string): void` — sets values through the native `HTMLInputElement.prototype` value setter, then dispatches bubbling `input` and `change` events; fills only the fields that exist.
  - `capture.ts`: `installCapture(send: (c: Captured) => void, now: () => number)` — listens in the capture phase for trusted `click` on a submit button of a form with a non-empty password field, and trusted `keydown` Enter in a field of such a form; ignores untrusted events and plain `submit` events; reads the values at that moment (the rules of §7.4 step 1, `current_password` when the first of 2–3 password fields differs from the last); at most one capture per second.
  - `pagestate.ts`: `installPageState(send: (s: { has_password_field: boolean }) => void)` — reports at load and on every change of the visible-password-field answer (a `MutationObserver` with a 100 ms debounce, plus `visibilitychange`/`resize` checks).
  - `main.ts`: answers `Probe` with `RegisterFrame` when `findLoginForm` finds a form; registers once on its own when a form first appears; handles `Fill` (re-detects the form, then `fillForm`); every handler in `try/catch` so nothing throws into the page.

- [ ] **Step 1: Write the failing tests** in `content.spec.ts` (Playwright; the content script is injected into the fixture pages with `page.addInitScript`/`addScriptTag` from `dist/content.js` with a test shim for `chrome.runtime.sendMessage` that records messages, so this task needs no extension load yet):
  - `detects_login_and_username_rule` (login.html: username by `autocomplete`; a form without it: the nearest text field before the password)
  - `hidden_password_is_not_a_form`
  - `fill_sets_values_page_sees_them` (controlled.html shows its state from `input` events → equals the filled values)
  - `fill_one_step` (two-step-user.html has only a username → only it is filled)
  - `late_form_registers` (late-form.html adds the form after 1 s → a `RegisterFrame` arrives)
  - `capture_on_trusted_click_and_enter` (Playwright `click` and `press("Enter")` are trusted → one `Captured` each, with the values)
  - `no_capture_from_script` (a page script calls `form.requestSubmit()`, `button.click()` and dispatches a synthetic `submit` → no `Captured`)
  - `change_form_current_password` (change.html with current/new/confirm → `password` = new, `current_password` = current; change-nouser.html → `username` empty)
  - `capture_rate_limit` (two trusted clicks 200 ms apart → one `Captured`)
  - `page_state_reports_changes` (spa-hide.html hides the form, then shows it → reports `false` then `true`)
  - `nothing_throws_into_page` (a page that overrides `HTMLInputElement.prototype.value` to throw → no page error event)
- [ ] **Step 2:** Run `cd apps/extension && npx playwright install chromium` (one time; report the download size) and `npx playwright test test/e2e/content.spec.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement the content modules and the fixtures.
- [ ] **Step 4:** Run `npm run build && npx playwright test test/e2e/content.spec.ts`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(extension): the content script for detection, fill and capture`.

### Task 14: Pending saves, the success sign and the save or update flow (background)

Design §7.4 steps 2–4, §6.1 "Stale answers".

**Files:**
- Create: `apps/extension/src/background/pending.ts`, `test/unit/pending.test.ts`
- Modify: `apps/extension/src/background/main.ts`, `api.ts` (the `pending` part of `state`, and `save`, `update`, `notNow`)

**Interfaces:**
- Consumes: `HostPort`, `FrameRegistry`, `api.ts` (Task 12); `Captured`, `PageState` messages (Task 13).
- Produces:
  - `pending.ts` (pure, `now` passed in):
    - `type SignState = "Watching" | "Gone" | "Back"`
    - `type Pending = { id: string, tabId: number, origin: string, documentId: string, username: string, password: string, currentPassword: string | null, capturedAt: number, sign: SignState, goneSince: number | null, frames: Record<string, { top: boolean, visible: boolean }>, decided: boolean, check: "waiting" | "known" | "new" | "changed", items: Item[] }`
    - `onCapture(state, tabId, captured, sender, now) -> state` (replaces the tab's pending; a new `id`; `frames` starts with the capturing document as `visible: true`)
    - `onPageState(state, tabId, frame: { documentId: string, top: boolean }, hasPasswordField: boolean, now) -> state`: records the frame's latest answer in `frames` (any origin); a `top` report with a new `documentId` removes the entries of the tab's earlier documents (they are gone). `Watching` → `Gone` when every entry of `frames` has `visible: false` (sets `goneSince`); `Gone` → `Back` when any report has `visible: true`; `Back` drops the pending at once (design §7.4 step 2)
    - `decide(state, now) -> { state, ready: Pending[], dropped: string[] }` (at `capturedAt + 15000`: ready when `sign === "Gone"` and `now - goneSince >= 3000` at the decision time, i.e. `goneSince <= capturedAt + 12000`; else dropped)
    - `expire(state, now) -> { state, dropped }` (older than 600000 ms)
    - `onTabClosed`, `onLocked`, `onPortClosed` (drop all), `applyCheck(state, id, answer)` (changes only the pending with that `id`)
    - `DECISION_MS = 15000`, `SETTLE_MS = 3000`, `EXPIRY_MS = 600000`
  - `main.ts`: keeps the state in `chrome.storage.session` (one key), runs `decide` and `expire` from a `setTimeout` at the decision time, from a `chrome.alarms` alarm (period 1 minute) for the expiry, at service worker start, at popup open and before every pending action. After a decision: if `port.isOpen` and `port.locked === false` → `CheckLogin`; if the port is closed → no connect (the check waits for the popup to open the port); if locked → waits for `Unlocked`. Badge: `chrome.action.setBadgeText({ tabId, text: "1" })` with the teal background `#0E7C66` for `new`, `changed` and `waiting` after the decision; cleared otherwise.
  - `api.ts`: `state(...).pending` = `{ id, site, kind: "new" | "changed" | "waiting", username, vaults: {id, name}[], lastVault?: string, candidates: Account[], siteAccounts: Account[] }` (`siteAccounts` from `ListMatching` for the pending origin, sent at popup open, design §7.4 step 4); `save(id, vaultId, username)` → `SaveCredential` with the stored password; when `username` equals one or more `siteAccounts` usernames exactly, the popup asks `update` instead (the switch is in Task 15, the data is here); `update(id, ref)` → `UpdatePassword` with that entry's stored username; `notNow(id)`. The last used vault id is kept in `chrome.storage.local` (`lastVault`).

- [ ] **Step 1: Write the failing tests** in `pending.test.ts`:
  - `watching_ignores_visible_field` (the form is visible at the capture → stays `Watching`)
  - `gone_then_decided_ready` (gone at +1 s, decision at +15 s → ready)
  - `gone_too_late_is_dropped` (gone at +12.5 s → dropped)
  - `back_drops` (gone at +1 s, a visible field at +5 s → `Back`, dropped at once, not visible)
  - `redirect_to_other_origin_with_password_drops` (a `top` report with a new document and a visible field of another origin → never `Gone`, dropped at the decision)
  - `iframe_with_password_keeps_watching` (the capturing frame reports none, another frame of the tab reports a visible field → not `Gone`)
  - `nothing_visible_before_decision` (the popup view of a pending before +15 s is `undefined`)
  - `decide_after_worker_restart` (state saved at +2 s, `decide` called at +40 s from the stored times → the same result as on time)
  - `expiry_after_ten_minutes` (and `expire` at +9 min keeps it)
  - `latest_capture_wins_and_stale_check_ignored` (capture 1, capture 2 on the same tab, `applyCheck` for capture 1's id → no change)
  - `locked_and_port_closed_drop_all`, `tab_closed_drops`
- [ ] **Step 2:** Run `npm test`. Expected: FAIL.
- [ ] **Step 3:** Implement `pending.ts` and the wiring.
- [ ] **Step 4:** Run `npm run typecheck && npm test && npm run build`. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(extension): save and update after a working login`.

### Task 15: The popup

Design §7 (all popup states and texts), §9 (look, state cleared on close and on `Locked`).

**Files:**
- Create: `apps/extension/src/popup/popup.html`, `popup.css`, `main.ts`, `view.ts` (pure render functions from a state object to DOM, for tests), `test/e2e/popup.spec.ts`
- Modify: `apps/extension/build.mjs` if the popup needs new entry files

**Interfaces:**
- Consumes: `api.ts` state and actions (Tasks 12, 14) through `chrome.runtime.sendMessage`.
- Produces: the popup with these states and exact texts (Global Constraints): not running; not paired (name field, `Connect`); pairing (`Confirm in p2pass`); locked (`Unlock p2pass`); no vaults (text and a button that sends `showApp`); ready: the pending prompt at the top when present (`new`: username field, vault select with `lastVault` selected, `Save`, `Not now`; a typed username that equals a site account switches to the update prompt for it, with a selection when several match; `changed`: site, vault name, exact username, `Update`, `Not now`, a selection for several candidates; `waiting`: `Unlock p2pass to save the login for <site>.` and `Unlock p2pass`), then one group per site with its accounts (`Not secure (http)` on `secure: false`), then the search field and its results (`Not for this site` and `Open in p2pass` for a result without a fill). Keyboard: arrow keys move in the account list, Enter fills; the search field takes focus when there are no site accounts. `window.close()` after a fill, a save, an update and `Open in p2pass`. The look: system font, neutral greys, accent `#0E7C66` (dark `#3CCBA8`), light and dark from `prefers-color-scheme`; width 360 px. The popup never stores state; it asks the background again at each open.

- [ ] **Step 1: Write the failing tests** in `popup.spec.ts` (Playwright, the built popup page opened as a file page with a fake `chrome.runtime.sendMessage` that returns fixed states): one test per state that checks the exact texts; `typed_existing_username_switches_to_update`; `http_account_shows_not_secure`; `search_result_for_other_site_offers_open_in_p2pass`; `keyboard_fill` (arrow down, Enter → the fake got `fill` with the second account's ref); `locked_state_replaces_accounts` (a ready state, then a `Locked` state → no account row is left in the DOM).
- [ ] **Step 2:** Run `npm run build && npx playwright test test/e2e/popup.spec.ts`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run the same. Expected: PASS.
- [ ] **Step 5:** Commit: `feat(extension): the popup`.

### Task 16: End-to-end tests with the loaded extension and a mock native host

Design §10.5.

**Files:**
- Create: `apps/extension/test/e2e/mock-host.mjs` (a Node script that speaks the framing on stdin/stdout and answers the §5 messages from a scenario file named by an environment variable), `test/e2e/mock-host.sh` (the `path` of the test manifest; `exec node mock-host.mjs`), `test/e2e/extension.spec.ts`, `test/e2e/fixtures.ts` (a Playwright fixture that launches `chromium.launchPersistentContext` with `--disable-extensions-except` and `--load-extension` on `dist/`, the host resolver rules, the test certificate, and the host manifest)
- Modify: `apps/extension/package.json` (`"e2e": "playwright test"`), `scripts/check.sh` (the e2e run; if `npx playwright --version` works but the Chromium build is missing, stop with `run: (cd apps/extension && npx playwright install chromium)`)

**Interfaces:**
- Consumes: everything of Tasks 7, 12–15.
- Produces: the e2e suite. First step of the task: find where the Playwright Chromium on macOS reads native messaging manifests when it runs with a custom `--user-data-dir` (`<user-data-dir>/NativeMessagingHosts/` or a fixed per-user directory). If it is the user data directory, write the test manifest there. If it is a fixed directory, write it to that directory (Chromium's own, never `Google/Chrome`), with the mock's path, and remove it after the run. Report which one in the task report.

- [ ] **Step 1: Write the failing tests** in `extension.spec.ts`:
  - `pair_then_fill_top_frame` (mock answers `Paired`; then on `https://a.example/login.html` the popup — opened as `chrome-extension://<id>/popup.html?tab=<id>` through the test-only target-tab path of Task 12 — lists the account; a click fills; the page state shows the values)
  - `fill_cross_origin_iframe_only_that_frame` (iframe-outer on `a.example`, inner on `b.example`; the mock lists an account only for `b.example`; the fill reaches the inner frame; the outer form stays empty)
  - `navigation_during_get_credential_drops_fill` (the mock delays `Credential` 1 s; the test navigates the tab in that time → the new page has empty fields)
  - `worker_stopped_before_popup_still_fills` (stop the service worker through CDP `ServiceWorker.stopAllWorkers`, then open the popup and fill)
  - `content_script_cannot_read_token` (a CDP session on the page: `Runtime.enable`, find the execution context whose `auxData.type` is `"isolated"` and whose `name` is the extension's name, `Runtime.evaluate` of `chrome.storage.local.get(null)` with `awaitPromise` → an error, never the token)
  - `late_form_fills` (Review Focus 1: on `late-form.html`, open the popup after 2 s → the account is listed and the fill works)
  - `synthetic_submit_no_capture` (`requestSubmit`, `button.click`, synthetic `submit` → after 16 s, no badge, the mock got no `CheckLogin`)
  - `save_after_working_login` (submit on login.html, which goes to success.html → after 15 s the badge shows; the popup's Save → the mock got `SaveCredential` with the hex of the typed password)
  - `failed_login_no_badge` (error-reload.html shows the form again → no badge after 16 s)
  - `update_after_change_and_on_change_page_without_username` (mock answers `Changed`; Update → the mock got `UpdatePassword`)
  - `known_sets_no_badge`
  - `http_site_fills_and_shows_not_secure` (on `http://h.example`)
  - `states_locked_not_paired_not_running_removed` (mock scenarios; `not running` = the mock exits at once; `removed` = an `Unpaired` push)
  - `mock_exits_during_get_credential` (the popup leaves the waiting state; Review Focus 4)
  - `popup_on_about_blank_shows_search_only` (Review Focus 5)
- [ ] **Step 2:** Run `npm run build && npm run e2e`. Expected: FAIL.
- [ ] **Step 3:** Implement the mock, the fixture and any fix the tests show in Tasks 12–15 code (each fix named in the report).
- [ ] **Step 4:** Run `npm run build && npm run e2e`, then `scripts/check.sh`. Expected: PASS.
- [ ] **Step 5:** Commit: `test(extension): end-to-end tests with a mock native host`.

### Task 17: Spec, ADR and manual test updates

Design §11, §10.6.

**Files:**
- Modify: `docs/superpowers/specs/2026-08-23-p2pass-design.md` (§8, §9.1, §9.2, §9.3, §9.4, §10, §11, §13), `docs/adr/0013-extension-thin-client-native-messaging.md`, `docs/adr/0014-browser-acl-pair-once-per-vault.md`, `docs/adr/0019-phasing-and-v1-scope.md`, `docs/adr/README.md` if it lists statuses
- Create: `docs/testing/extension-manual.md`, `apps/extension/README.md` (build and load unpacked, in five steps)

**Interfaces:**
- Consumes: the built behavior (Tasks 1–16); the design §11 list is the checklist.

- [ ] **Step 1:** Write each amendment as a dated paragraph "Amended 2026-11-19 (browser extension design)" in the base spec section it changes, with the content the design §11 lists, and a dated "Note 2026-11-19" in each ADR.
- [ ] **Step 2:** Write `docs/testing/extension-manual.md` with steps X1–X12 and an empty result column: X1 the host manifest exists after the first start of the signed app; X2 load unpacked and the id equals `EXTENSION_ID`; X3 pairing with one vault; X4 fill on a real `https` site; X5 fill on a site with the login in an iframe; X6 fill on an `http:` LAN site (for example Home Assistant) with `Not secure (http)`; X7 save a new login after a working login (the badge after about 15 s); X8 update a changed password, then the previous password in the desktop detail; X9 a failed login gives no question; X10 locked p2pass: `Unlock p2pass` brings the app to the front; X11 p2pass quit, then the popup starts it and Chrome stays in front; X12 remove the browser in Settings, then the popup shows the pairing state. Precondition lines: the renewed profile, the signed build, a backup of `p2pass.sqlite3` and `p2pass.sqlite3-wal` made with p2pass quit.
- [ ] **Step 3:** Run `scripts/check.sh`. Expected: PASS.
- [ ] **Step 4:** Commit: `docs: browser extension amendments, ADR notes and the manual test`.

---

## Delivery after the tasks (controller, with the user)

1. The user renews the provisioning profile (design P1).
2. With p2pass quit (`pgrep` first; ask the user to quit it), copy `~/Library/Application Support/p2pass/p2pass.sqlite3` and `p2pass.sqlite3-wal` (if present) to `p2pass.sqlite3.backup-2026-11-<day>` and `…-wal.backup-…` next to them (design P2).
3. `apps/desktop/bundle/make-app.sh --sign … --profile …`, install to `~/Applications/p2pass.app` as the install-flow memory says, `codesign --verify --deep --strict`.
4. The user starts p2pass, loads `apps/extension/dist` unpacked, and runs X1–X12.
