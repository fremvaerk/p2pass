# 0022 — Folders: one level per vault in v1, nesting in v2

Status: accepted; the "browser ACL" below is now the connected-app ACL for browsers and CLI clients (ADR 0024) · Date: 2026-10-31

## Context
A vault holds every entry in one flat list; large vaults get long. The user
asked for folders and wants folders inside folders later ("keep it in
mind"). Folders must fit the per-entry LWW sync (ADR 0004) and must not
blur the vault as the unit of pairing, keys and browser access (ADR 0005,
0014).

## Options considered
1. **No folders, vaults only.** Nothing to build, but a vault is a security
   and pairing boundary; using vaults to organize forces extra invites and
   ACL rows just to group entries.
2. **One level of folders per vault.** New entry kind `Folder { name }` (an
   ordinary LWW entry in the vault) plus a common field
   `folder: Option<entry_id>` on every entry.
3. **Nested folders now.** Two devices can concurrently move X into Y and Y
   into X; the merged tree has a cycle that needs a deterministic repair
   rule and tests. Rejected for v1 only.
4. **Tags only.** Many-to-many, no tree. Deferred; tags do not conflict with
   folders and can be added beside them.
5. **Folders as an access boundary** (per-folder devices or browser ACL).
   Rejected: per-folder keys or ACLs duplicate what a vault already is.

## Decision
Option 2. A folder belongs to exactly one vault and never spans two. The
vault stays the only boundary for pairing, keys and the browser ACL.
"Move to folder" rewrites one entry; "Move to vault" is a separate action
with its own confirmation (it re-encrypts under the other vault key and
changes which devices hold the item). The extension and iOS AutoFill ignore
folders; search spans all folders.

## Consequences
- **v2: folders inside folders** — add optional `parent: Option<entry_id>`
  to `Folder` plus a deterministic cycle-repair rule that every device
  applies the same way (designed with v2). v1 and v2 devices will not run
  side by side, so v1 needs no forward-compatibility rule for `parent`.
- Whole-entry LWW: a concurrent move and edit of the same item loses one
  change, the same trade-off as ADR 0004.
- Two devices can create same-name folders concurrently; both exist. No
  dedup.
- Deleting a folder writes one tombstone and keeps its items; they show
  under "No folder". Items are not rewritten, so a concurrent higher-stamped
  folder edit that undeletes the folder brings them back.
- An item whose folder is unknown (not yet synced, deleted, or not a
  `Folder`) shows under "No folder".
- Move to vault creates a new entry (fresh `entry_id`) in the target and a
  tombstone in the source, committed in one local transaction. A concurrent
  higher-stamped source edit can leave a copy in the source vault.
- Folder names are entry contents, encrypted under the vault key.
