//! The main window (Task 5; spec §8): the sidebar (each vault with its folders and "No
//! folder", and the "Kinds" section), the entry list, the search across every vault, the sync
//! status line of the selected vault, and the warning banners.
//!
//! Loads. Each list model comes from one synchronous core read on the blocking pool
//! (`dispatch_blocking_finally`, R23), at most one at a time per model: a request while one
//! runs marks it to run once more when it ends (`Loads`). So a burst of events (a first sync
//! sends many `EntriesChanged`) costs at most two reads, and results apply in the order of the
//! reads: an older read never replaces a newer one. A list or search result applies only if the
//! selection or the query is still the one it was read for.
//!
//! - The vault list: `vault().list()`, then per vault `entry().folders`, the "No folder" count
//!   (`entry().list(vault, NoFolder)`) and `vault().members` (another member?). On `ReloadAll`,
//!   `ReloadVaults`, `ReloadSummary`, and `ReloadRows` (the counts change).
//! - The list of the selection: `entry().list(vault, folder)` (about 85 ms at 10,000 entries,
//!   1A carry-forward), only when the selection changes or the selected vault's entries change,
//!   never per keystroke. The kind filter applies here, to the loaded list (core has none).
//! - The search: `core.search(query)` (about 1 ms) on every edit of a non-empty query, and
//!   again when entries change. It spans every vault and folder and ignores the sidebar.
//! - The diagnostics (R7, Task 4a): `core.diagnostics()` on `Unlocked` and `VaultsChanged`.
//! - The sync status and the LAN state: `CoreEvent::SyncStatus` and `LanBlocked`, and a read of
//!   `node.sync_status` and `node.lan_blocked()` when events may be lost (start, R14, unlock).
//!   A read result for a vault is dropped when an event for that vault came after the read was
//!   asked for: the event is newer.
//!
//! A result `Err(Locked)` of any of them is a no-op (Task 3 m9, R35): a lock raced the call, and
//! its `Locked` event shows the lock screen.
//!
//! The relay poll (R33) and the sync status are not session state: they stay across a lock.
//! The list models go with every new session (`clear_entry_state`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use super::{AppController, Followup};
use crate::core_api::{
    Core, Diagnostics, EntryId, EntrySummary, Error, FolderFilter, FolderSummary, Kind, MemberInfo,
    NAME_LIMIT, Node, Result, SyncStatus, Transport, VaultId, VaultSummary,
};
use crate::runtime::RtHandle;

/// The System Settings pane of the Local Network permission (SQ32).
pub const LOCAL_NETWORK_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork";

/// How long `Syncing` may last before the slow-sync line shows (R34).
pub const SLOW_SYNC_AFTER: Duration = Duration::from_secs(120);
/// The relay poll (R33): the first check waits up to 5 s, the later ones 2 s, every 60 s.
const RELAY_FIRST_CHECK: Duration = Duration::from_secs(5);
const RELAY_CHECK: Duration = Duration::from_secs(2);
const RELAY_PERIOD: Duration = Duration::from_secs(60);

const IN_SYNC: &str = "In sync";
const SYNCING: &str = "Syncing…";
const NO_PEERS: &str = "No other device online";
const PAUSED: &str = "reachable only via relay — sync paused";
const NO_RELAY_DETAIL: &str = "No relay server is reachable from this network, so devices on \
                               other networks cannot be found. Devices on this network still \
                               sync.";
const RELAY_ONLY_DETAIL: &str = "If your other device is on, the path to it may be relay-only. \
                                 A slow first connection can show this instead of 'sync \
                                 paused'.";
const SLOW_SYNC_DETAIL: &str = "Sync is taking long. On a very slow connection (below about 21 \
                                KB/s) sync restarts often.";
const FORK: &str = "This device identity is in use on two computers. Remove p2pass data on one \
                    of them and pair it again.";
const LAN_BLOCKED: &str = "LAN sync is blocked by macOS settings. Allow p2pass in System \
                           Settings → Privacy & Security → Local Network.";
const DAMAGE: &str = "Some data on this Mac could not be read. Your other devices still hold it.";
const NAME_EMPTY: &str = "Enter a vault name.";
const NO_FOLDER: &str = "No folder";

/// The "Kinds" section, in this order.
const KINDS: [(Kind, &str); 6] = [
    (Kind::Login, "Logins"),
    (Kind::Passkey, "Passkeys"),
    (Kind::Card, "Cards"),
    (Kind::Identity, "Identities"),
    (Kind::SshKey, "SSH keys"),
    (Kind::Secret, "Secrets"),
];

/// What a sidebar row selects.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RowKey {
    /// Every item of the vault.
    Vault(VaultId),
    Folder(VaultId, EntryId),
    /// The items of the vault in no folder.
    NoFolder(VaultId),
    /// The kind filter; it applies to the list of the vault row.
    Kind(Kind),
}

impl RowKey {
    /// The key as text, for the Slint row; [`RowKey::parse`] reads it back.
    pub fn token(&self) -> String {
        match self {
            RowKey::Vault(v) => format!("v:{}", v.to_hex()),
            RowKey::Folder(v, f) => format!("f:{}:{}", v.to_hex(), f.to_hex()),
            RowKey::NoFolder(v) => format!("n:{}", v.to_hex()),
            RowKey::Kind(k) => format!("k:{}", k.as_u8()),
        }
    }

    pub fn parse(token: &str) -> Option<RowKey> {
        let (tag, rest) = token.split_once(':')?;
        Some(match tag {
            "v" => RowKey::Vault(VaultId::from_hex(rest).ok()?),
            "f" => {
                let (v, f) = rest.split_once(':')?;
                RowKey::Folder(VaultId::from_hex(v).ok()?, EntryId::from_hex(f).ok()?)
            }
            "n" => RowKey::NoFolder(VaultId::from_hex(rest).ok()?),
            "k" => RowKey::Kind(Kind::from_u8(rest.parse().ok()?)?),
            _ => return None,
        })
    }
}

/// One row of the sidebar. `depth` 1: a folder or "No folder" under its vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SidebarRow {
    pub key: RowKey,
    pub label: String,
    pub count: usize,
    pub depth: u8,
}

/// One row of the entry list. `subtitle`: the username of a Login, the `rp_id` of a Passkey,
/// the field names of a Secret, else the kind. `lost_version`: the warning mark (Task 6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EntryRow {
    pub vault: VaultId,
    pub id: EntryId,
    pub kind: Kind,
    pub title: String,
    pub subtitle: String,
    pub lost_version: bool,
}

/// The sync status line of a vault (§2, §8). `detail`: the small text under it.
/// `show_relay_toggle`: "Allow relayed sync (still end-to-end encrypted)", shown while the vault
/// is paused, and while relayed sync is on (so that it can be turned off).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VaultStatusVm {
    pub text: String,
    pub detail: Option<String>,
    pub warning: bool,
    pub show_relay_toggle: bool,
    pub allow_relay: bool,
}

/// The button of a banner.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BannerAction {
    /// Opens [`LOCAL_NETWORK_SETTINGS_URL`] (the bridge does it, not the controller).
    OpenLocalNetworkSettings,
}

/// A warning over the list. `subject`: device names, which come from other devices: the UI
/// shows them as plain text that elides.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Banner {
    pub subject: Option<String>,
    pub text: String,
    pub action: Option<BannerAction>,
}

/// The "New vault" name dialog.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct CreateVaultForm {
    /// The message under the field.
    pub error: Option<String>,
    /// `vault().create` runs.
    pub busy: bool,
}

/// Everything the main window shows ([`AppController::main_vm`]). `MainVm::default()` is the
/// empty window that the bridge renders off the main page (R36).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct MainVm {
    pub sidebar: Vec<SidebarRow>,
    /// The highlighted sidebar rows: the vault, folder or "No folder" row of the list, and the
    /// row of the kind filter. None while a search shows.
    pub selected: Vec<RowKey>,
    pub searching: bool,
    pub list_title: String,
    pub list_subtitle: String,
    /// What the list says when it has no row.
    pub empty_text: String,
    pub rows: Vec<EntryRow>,
    pub selected_entry: Option<EntryId>,
    /// The status line of the vault the list shows; `None` while searching or without a vault.
    pub status: Option<VaultStatusVm>,
    pub banners: Vec<Banner>,
    pub create_vault: Option<CreateVaultForm>,
}

/// One vault of the sidebar.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VaultView {
    pub summary: VaultSummary,
    pub folders: Vec<FolderSummary>,
    /// Items in no folder (`entry().list(vault, NoFolder)`).
    pub no_folder: usize,
    /// The vault has a member other than this device.
    pub others: bool,
}

/// The sync status of one vault as the window knows it (R34: `syncing_since` is set when the
/// status turns `Syncing` and cleared on any other status).
#[derive(Clone, Debug)]
pub struct VaultSync {
    pub status: SyncStatus,
    pub syncing_since: Option<Instant>,
    /// The `AppController::status_events` value of the last event for this vault.
    event: u64,
}

/// The models with at most one read at a time.
#[derive(Clone, Copy, Debug)]
pub(super) enum LoadKind {
    Vaults,
    List,
    Search,
    Diagnostics,
    Status,
}

/// One read in flight per model, and whether it must run once more.
#[derive(Default)]
pub(super) struct Loads {
    next: u64,
    flights: [Flight; 5],
}

#[derive(Default)]
struct Flight {
    running: Option<u64>,
    again: bool,
}

impl Loads {
    /// A token for a new read of `kind`, or `None` when one runs (it runs once more when that
    /// one ends).
    fn start(&mut self, kind: LoadKind) -> Option<u64> {
        self.next += 1;
        let token = self.next;
        let flight = &mut self.flights[kind as usize];
        if flight.running.is_some() {
            flight.again = true;
            return None;
        }
        flight.running = Some(token);
        Some(token)
    }

    /// The read `token` of `kind` ended, in any session (the `finish` of its dispatch). Returns
    /// the followup that runs it once more, if a request came while it ran.
    fn end(&mut self, kind: LoadKind, token: u64) -> Vec<Followup> {
        let flight = &mut self.flights[kind as usize];
        if flight.running != Some(token) {
            return Vec::new();
        }
        flight.running = None;
        if !std::mem::take(&mut flight.again) {
            return Vec::new();
        }
        vec![match kind {
            LoadKind::Vaults => Followup::ReloadVaults,
            LoadKind::List => Followup::LoadList,
            LoadKind::Search => Followup::Search,
            LoadKind::Diagnostics => Followup::Diagnostics,
            LoadKind::Status => Followup::ReloadStatus,
        }]
    }
}

/// R34: the small text under the status line, from the status, the start of a `Syncing`, the
/// time now, the relay check (R33) and whether the vault has another member.
pub fn status_detail(
    status: &SyncStatus,
    syncing_since: Option<Instant>,
    now: Instant,
    slow_after: Duration,
    relay_online: Option<bool>,
    others: bool,
) -> Option<&'static str> {
    match status {
        SyncStatus::NoPeers if relay_online == Some(false) => Some(NO_RELAY_DETAIL),
        SyncStatus::NoPeers if others => Some(RELAY_ONLY_DETAIL),
        SyncStatus::Syncing
            if syncing_since
                .is_some_and(|since| now.saturating_duration_since(since) >= slow_after) =>
        {
            Some(SLOW_SYNC_DETAIL)
        }
        _ => None,
    }
}

/// The status line of a vault.
pub fn vault_status_vm(
    status: &SyncStatus,
    detail: Option<&str>,
    allow_relay: bool,
) -> VaultStatusVm {
    let (text, warning, paused) = match status {
        SyncStatus::InSync => (IN_SYNC.to_owned(), false, false),
        SyncStatus::Syncing => (SYNCING.to_owned(), false, false),
        SyncStatus::NoPeers => (NO_PEERS.to_owned(), false, false),
        SyncStatus::Paused { relay_only } => {
            (format!("{} {PAUSED}", device_names(relay_only)), true, true)
        }
    };
    VaultStatusVm {
        text,
        detail: detail.map(str::to_owned),
        warning,
        show_relay_toggle: paused || allow_relay,
        allow_relay,
    }
}

/// A device as the window names it: its name, or the first 8 hex characters of its `PeerId`
/// when it has none. The name comes from that device (untrusted text, 1B carry-forward).
pub fn device_label(member: &MemberInfo) -> String {
    match &member.name {
        Some(name) if !name.is_empty() => name.clone(),
        _ => member.peer.to_hex()[..8].to_owned(),
    }
}

fn device_names(members: &[MemberInfo]) -> String {
    members
        .iter()
        .map(device_label)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The message for a vault name that core would refuse (1 to 512 bytes), if any.
fn vault_name_error(name: &str) -> Option<String> {
    if name.is_empty() {
        Some(NAME_EMPTY.into())
    } else if name.len() > NAME_LIMIT {
        Some(too_long(name.len()))
    } else {
        None
    }
}

fn too_long(len: usize) -> String {
    format!("This name is too long ({len} of {NAME_LIMIT} bytes).")
}

fn vault_label(name: &str) -> String {
    if name.is_empty() {
        "Unnamed vault".into()
    } else {
        name.into()
    }
}

fn items(n: usize) -> String {
    if n == 1 {
        "1 item".into()
    } else {
        format!("{n} items")
    }
}

fn kind_label(kind: Kind) -> &'static str {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("", |(_, label)| label)
}

fn entry_row(s: &EntrySummary) -> EntryRow {
    let subtitle = match s.kind {
        Kind::Login => s
            .username
            .clone()
            .filter(|u| !u.is_empty())
            .or_else(|| s.urls.first().cloned())
            .unwrap_or_default(),
        Kind::Passkey => s.rp_id.clone().unwrap_or_default(),
        Kind::Secret => s.field_names.join(", "),
        Kind::Card => "Card".into(),
        Kind::Identity => "Identity".into(),
        Kind::SshKey => "SSH key".into(),
        Kind::VaultMeta | Kind::Folder => String::new(),
    };
    EntryRow {
        vault: s.vault,
        id: s.id,
        kind: s.kind,
        title: s.title.clone(),
        subtitle,
        lost_version: s.lost_version,
    }
}

/// Damage that the window warning reports (R7).
fn damaged(d: &Diagnostics) -> bool {
    !d.unreadable_vaults.is_empty()
        || !d.damaged_vaults.is_empty()
        || d.damaged_entries > 0
        || d.skipped_rows > 0
}

/// The sidebar data of every vault this session can read. A vault that goes away during the
/// read (left) is left out.
fn read_vaults(core: &Core) -> Result<Vec<VaultView>> {
    let mut out = Vec::new();
    for summary in core.vault().list()? {
        let vault = summary.id;
        let read = (|| {
            let folders = core.entry().folders(vault)?;
            let no_folder = core.entry().list(vault, FolderFilter::NoFolder)?.len();
            let others = core.vault().members(vault)?.iter().any(|m| !m.is_self);
            Ok::<_, Error>((folders, no_folder, others))
        })();
        let (folders, no_folder, others) = match read {
            Ok(read) => read,
            Err(Error::NotFound) => continue,
            Err(e) => return Err(e),
        };
        out.push(VaultView {
            summary,
            folders,
            no_folder,
            others,
        });
    }
    Ok(out)
}

/// The LAN state and the sync status of every listed vault (none while locked).
fn read_status<T: Transport>(node: &Node<T>) -> (bool, Vec<(VaultId, SyncStatus)>) {
    let vaults = node.core().vault().list().unwrap_or_default();
    let status = vaults
        .iter()
        .map(|v| (v.id, node.sync_status(v.id)))
        .collect();
    (node.lan_blocked(), status)
}

impl<T: Transport> AppController<T> {
    // ------------------------------------------------------------------- the view model

    /// The main window now. `now` decides the slow-sync line (R34).
    pub fn main_vm(&self, now: Instant) -> MainVm {
        let ui = &self.ui;
        let searching = !ui.query.is_empty();
        let shown = ui
            .selected_vault
            .and_then(|id| ui.vaults.iter().find(|v| v.summary.id == id));

        let mut selected = Vec::new();
        if !searching {
            if let Some(vault) = ui.selected_vault {
                selected.push(match ui.selected_folder {
                    FolderFilter::All => RowKey::Vault(vault),
                    FolderFilter::NoFolder => RowKey::NoFolder(vault),
                    FolderFilter::Folder(f) => RowKey::Folder(vault, f),
                });
            }
            selected.extend(ui.selected_kind.map(RowKey::Kind));
        }

        let rows: Vec<EntryRow> = if searching {
            ui.results.iter().map(entry_row).collect()
        } else {
            ui.rows
                .iter()
                .filter(|r| ui.selected_kind.is_none_or(|k| r.kind == k))
                .map(entry_row)
                .collect()
        };

        let (list_title, list_subtitle) = if searching {
            (
                "Search".to_owned(),
                format!("{} in all vaults", items(rows.len())),
            )
        } else if let Some(view) = shown {
            let folder = match ui.selected_folder {
                FolderFilter::All => "All items".to_owned(),
                FolderFilter::NoFolder => NO_FOLDER.to_owned(),
                FolderFilter::Folder(f) => view
                    .folders
                    .iter()
                    .find(|x| x.id == f)
                    .map_or_else(|| "All items".to_owned(), |x| x.name.clone()),
            };
            let mut parts = vec![folder];
            parts.extend(ui.selected_kind.map(|k| kind_label(k).to_owned()));
            parts.push(items(rows.len()));
            (vault_label(&view.summary.name), parts.join(" · "))
        } else {
            ("No vault".to_owned(), String::new())
        };
        let empty_text = if searching {
            "No items match the search."
        } else if ui.vaults.is_empty() {
            "Create a vault to store your items."
        } else {
            "No items here."
        };

        let status = shown.filter(|_| !searching).map(|view| {
            let sync = ui.sync.get(&view.summary.id);
            let status = sync.map_or(&SyncStatus::NoPeers, |s| &s.status);
            let detail = status_detail(
                status,
                sync.and_then(|s| s.syncing_since),
                now,
                self.slow_sync_after,
                ui.relay_online,
                view.others,
            );
            vault_status_vm(status, detail, view.summary.allow_relay)
        });

        MainVm {
            sidebar: self.sidebar(),
            selected,
            searching,
            list_title,
            list_subtitle,
            empty_text: empty_text.into(),
            rows,
            selected_entry: ui.selected_entry,
            status,
            banners: self.banners(),
            create_vault: ui.create_vault.clone(),
        }
    }

    fn sidebar(&self) -> Vec<SidebarRow> {
        let mut rows = Vec::new();
        for view in &self.ui.vaults {
            let vault = view.summary.id;
            rows.push(SidebarRow {
                key: RowKey::Vault(vault),
                label: vault_label(&view.summary.name),
                count: view.summary.entry_count,
                depth: 0,
            });
            rows.extend(view.folders.iter().map(|f| SidebarRow {
                key: RowKey::Folder(vault, f.id),
                label: if f.name.is_empty() {
                    "Unnamed folder".into()
                } else {
                    f.name.clone()
                },
                count: f.entry_count,
                depth: 1,
            }));
            rows.push(SidebarRow {
                key: RowKey::NoFolder(vault),
                label: NO_FOLDER.into(),
                count: view.no_folder,
                depth: 1,
            });
        }
        // The counts of the list that the kind filter applies to.
        rows.extend(KINDS.iter().map(|&(kind, label)| SidebarRow {
            key: RowKey::Kind(kind),
            label: label.into(),
            count: self.ui.rows.iter().filter(|r| r.kind == kind).count(),
            depth: 0,
        }));
        rows
    }

    /// The window banners (LAN, damage), then the warnings of each vault in sidebar order
    /// (missing sync key, quarantine, forked device identity). A fork banner that another vault
    /// shows already is not repeated.
    fn banners(&self) -> Vec<Banner> {
        let ui = &self.ui;
        let plain = |text: String| Banner {
            subject: None,
            text,
            action: None,
        };
        let mut out = Vec::new();
        if ui.lan_blocked {
            out.push(Banner {
                subject: None,
                text: LAN_BLOCKED.into(),
                action: Some(BannerAction::OpenLocalNetworkSettings),
            });
        }
        let missing: Vec<VaultId> = match &ui.diagnostics {
            Some(d) => {
                if damaged(d) {
                    out.push(plain(DAMAGE.into()));
                }
                d.missing_topic_keys.clone()
            }
            None => Vec::new(),
        };
        let missing_text = |name: &str| {
            format!("{name} cannot sync on this Mac: its sync key is missing from the keychain.")
        };
        for view in &ui.vaults {
            let name = vault_label(&view.summary.name);
            if missing.contains(&view.summary.id) {
                out.push(plain(missing_text(&name)));
            }
            if view.summary.quarantined > 0 {
                out.push(plain(format!(
                    "Some items in {name} could not be read on this device."
                )));
            }
            if !view.summary.forked.is_empty() {
                let fork = Banner {
                    subject: Some(device_names(&view.summary.forked)),
                    text: FORK.into(),
                    action: None,
                };
                if !out.contains(&fork) {
                    out.push(fork);
                }
            }
        }
        // A vault that this session cannot read is not in the sidebar: its id names it.
        let listed: HashSet<VaultId> = ui.vaults.iter().map(|v| v.summary.id).collect();
        for vault in missing.iter().filter(|v| !listed.contains(v)) {
            out.push(plain(missing_text(&vault.to_hex()[..8])));
        }
        out
    }

    // --------------------------------------------------------------------- user actions

    /// A click on a sidebar row. A vault, folder or "No folder" row loads that list (and ends a
    /// search); a kind row sets the kind filter, or clears it when it is the filter already, with
    /// no core call.
    pub fn select_row(this: &Arc<Mutex<Self>>, rt: &RtHandle, key: RowKey) {
        let followups = Self::guard(this).select(key);
        Self::run_followups(this, rt, followups);
    }

    fn select(&mut self, key: RowKey) -> Vec<Followup> {
        let ui = &mut self.ui;
        let searching = !ui.query.is_empty();
        ui.query.clear();
        ui.results.clear();
        let (vault, folder) = match key {
            RowKey::Kind(kind) => {
                ui.selected_kind = (searching || ui.selected_kind != Some(kind)).then_some(kind);
                // The open item goes when the filter hides it (or a search showed it).
                if let Some(entry) = ui.selected_entry {
                    let shown = ui
                        .rows
                        .iter()
                        .any(|r| r.id == entry && ui.selected_kind.is_none_or(|k| r.kind == k));
                    if searching || !shown {
                        ui.selected_entry = None;
                    }
                }
                return Vec::new();
            }
            RowKey::Vault(v) => (v, FolderFilter::All),
            RowKey::Folder(v, f) => (v, FolderFilter::Folder(f)),
            RowKey::NoFolder(v) => (v, FolderFilter::NoFolder),
        };
        if ui.selected_vault != Some(vault) || ui.selected_folder != folder {
            ui.selected_vault = Some(vault);
            ui.selected_folder = folder;
            ui.rows.clear();
            ui.selected_entry = None;
        } else if searching {
            ui.selected_entry = None;
        }
        vec![Followup::LoadList]
    }

    /// An edit of the search field. A non-empty query searches every vault and folder
    /// (`core.search`); the open item goes. An empty one shows the list of the selection again.
    pub fn set_query(this: &Arc<Mutex<Self>>, rt: &RtHandle, query: String) {
        let followups = {
            let mut c = Self::guard(this);
            if query == c.ui.query {
                return;
            }
            c.ui.query = query;
            c.ui.selected_entry = None;
            if c.ui.query.is_empty() {
                c.ui.results.clear();
                Vec::new()
            } else {
                vec![Followup::Search]
            }
        };
        Self::run_followups(this, rt, followups);
    }

    /// Opens the "New vault" name dialog.
    pub fn open_create_vault(&mut self) {
        self.ui.create_vault = Some(CreateVaultForm::default());
    }

    /// Closes the name dialog. A create that runs still ends; its vault shows in the list.
    pub fn cancel_create_vault(&mut self) {
        self.ui.create_vault = None;
    }

    /// "Create" in the name dialog: a name of 1 to 512 bytes goes to `vault().create` off the
    /// UI thread; another shows its message and calls no core. On success the dialog closes and
    /// the new vault is selected once the vault list shows it.
    pub fn create_vault(this: &Arc<Mutex<Self>>, rt: &RtHandle, name: String) {
        let core = {
            let mut c = Self::guard(this);
            let Some(form) = c.ui.create_vault.as_mut() else {
                return;
            };
            if form.busy {
                return;
            }
            form.error = vault_name_error(&name);
            if form.error.is_some() {
                return;
            }
            form.busy = true;
            c.node.core().clone()
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || core.vault().create(&name),
            |c, result| c.vault_created(result),
        );
    }

    fn vault_created(&mut self, result: Result<VaultId>) -> Vec<Followup> {
        let form = self.ui.create_vault.as_mut();
        match result {
            Ok(vault) => {
                self.ui.create_vault = None;
                // Its `VaultsChanged` reloads the vault list, which then selects it.
                self.new_vault = Some(vault);
                if self.ui.vaults.iter().any(|v| v.summary.id == vault) {
                    return self.select_new_vault();
                }
            }
            // The `Locked` event clears the dialog.
            Err(Error::Locked) => {}
            Err(e) => {
                if let Some(form) = form {
                    form.busy = false;
                    form.error = Some(match e {
                        Error::Schema(_) => format!("The name must be 1 to {NAME_LIMIT} bytes."),
                        e => format!("Could not create the vault: {e}"),
                    });
                }
            }
        }
        Vec::new()
    }

    fn select_new_vault(&mut self) -> Vec<Followup> {
        match self.new_vault.take() {
            Some(vault) => self.select(RowKey::Vault(vault)),
            None => Vec::new(),
        }
    }

    /// The toggle "Allow relayed sync" of the selected vault: `vault().set_allow_relay` off the
    /// UI thread; its `VaultsChanged` reloads the vault list, and the toggle follows it.
    pub fn set_allow_relay(this: &Arc<Mutex<Self>>, rt: &RtHandle, allow: bool) {
        let (core, vault) = {
            let c = Self::guard(this);
            let Some(vault) = c.ui.selected_vault else {
                return;
            };
            (c.node.core().clone(), vault)
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || core.vault().set_allow_relay(vault, allow),
            |c, result| {
                if let Err(e) = result
                    && !matches!(e, Error::Locked)
                {
                    c.ui.toast = Some(format!("Could not change the relay setting: {e}"));
                }
                Vec::new()
            },
        );
    }

    /// A click on the toast.
    pub fn dismiss_toast(&mut self) {
        self.ui.toast = None;
    }

    // --------------------------------------------------------------------- relay, status

    /// The result of the relay check (R33). Not session state: it stays across a lock.
    pub fn set_relay_online(&mut self, online: bool) {
        self.ui.relay_online = Some(online);
    }

    /// R33: the relay poll, on the runtime: `OnlineCheck` with 5 s once, then with 2 s every
    /// 60 s. Each result goes to `set_relay_online` on the UI thread, then the window renders;
    /// no epoch check (relay status is not session state). The task holds the controller weakly
    /// and ends with it, or at the runtime shutdown (a pending check does not delay quit).
    pub fn start_relay_poll(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let online = Arc::clone(&Self::guard(this).online);
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        rt.spawn(async move {
            let mut timeout = RELAY_FIRST_CHECK;
            loop {
                let up = online(timeout).await;
                if ctl.strong_count() == 0 {
                    return;
                }
                let ctl = Weak::clone(&ctl);
                post.post(move || Self::relay_checked(&ctl, up));
                // Built here, on a runtime worker (a sleep built outside the runtime panics).
                tokio::time::sleep(RELAY_PERIOD).await;
                timeout = RELAY_CHECK;
            }
        });
    }

    fn relay_checked(ctl: &Weak<Mutex<Self>>, online: bool) {
        let Some(ctl) = ctl.upgrade() else {
            return;
        };
        let hook = {
            let mut c = Self::guard(&ctl);
            c.set_relay_online(online);
            c.on_change.clone()
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// `CoreEvent::SyncStatus`: the status of `vault`, also while locked (sync runs locked).
    /// Returns the timer of a new `Syncing` (R34).
    pub(super) fn on_sync_status(&mut self, vault: VaultId, status: SyncStatus) -> Vec<Followup> {
        self.status_events += 1;
        let event = self.status_events;
        let followups = self.set_status(vault, status, Instant::now());
        if let Some(sync) = self.ui.sync.get_mut(&vault) {
            sync.event = event;
        }
        followups
    }

    /// `CoreEvent::LanBlocked`.
    pub(super) fn on_lan_blocked(&mut self, blocked: bool) {
        self.status_events += 1;
        self.lan_event = self.status_events;
        self.ui.lan_blocked = blocked;
    }

    fn set_status(&mut self, vault: VaultId, status: SyncStatus, now: Instant) -> Vec<Followup> {
        let sync = self.ui.sync.entry(vault).or_insert(VaultSync {
            status: SyncStatus::NoPeers,
            syncing_since: None,
            event: 0,
        });
        let was_syncing = sync.status == SyncStatus::Syncing && sync.syncing_since.is_some();
        sync.status = status;
        if sync.status != SyncStatus::Syncing {
            sync.syncing_since = None;
        } else if !was_syncing {
            sync.syncing_since = Some(now);
            return vec![Followup::SlowSyncCheck];
        }
        Vec::new()
    }

    /// The result of a status read asked for when `status_events` was `asked`. A vault with an
    /// event after that keeps the event's status.
    fn apply_status(
        &mut self,
        asked: u64,
        lan_blocked: bool,
        status: Vec<(VaultId, SyncStatus)>,
        now: Instant,
    ) -> Vec<Followup> {
        if self.lan_event <= asked {
            self.ui.lan_blocked = lan_blocked;
        }
        let mut followups = Vec::new();
        for (vault, status) in status {
            if self.ui.sync.get(&vault).is_none_or(|s| s.event <= asked) {
                followups.extend(self.set_status(vault, status, now));
            }
        }
        followups
    }

    // ------------------------------------------------------------------------ the loads

    /// `ReloadRows(vault)`: entries of `vault` changed. The counts of the sidebar, the list if
    /// it shows `vault`, and the search, which spans every vault.
    pub(super) fn entries_changed(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId) {
        let (list, search) = {
            let c = Self::guard(this);
            (c.ui.selected_vault == Some(vault), !c.ui.query.is_empty())
        };
        Self::load_vaults(this, rt);
        if list {
            Self::load_list(this, rt);
        }
        if search {
            Self::load_search(this, rt);
        }
    }

    pub(super) fn load_vaults(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (token, core) = {
            let mut c = Self::guard(this);
            let Some(token) = c.loads.start(LoadKind::Vaults) else {
                return;
            };
            (token, c.node.core().clone())
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || read_vaults(&core),
            move |c| c.loads.end(LoadKind::Vaults, token),
            |c, result| c.apply_vaults(result),
        );
    }

    fn apply_vaults(&mut self, result: Result<Vec<VaultView>>) -> Vec<Followup> {
        match result {
            Ok(vaults) => self.ui.vaults = vaults,
            Err(Error::Locked) => return Vec::new(),
            Err(e) => {
                self.ui.toast = Some(format!("Could not load the vaults: {e}"));
                return Vec::new();
            }
        }
        let listed: HashSet<VaultId> = self.ui.vaults.iter().map(|v| v.summary.id).collect();
        // A vault that was left gets no final `SyncStatus` (1B carry-forward).
        self.ui.sync.retain(|vault, _| listed.contains(vault));
        if self.new_vault.is_some_and(|v| listed.contains(&v)) {
            return self.select_new_vault();
        }
        match self.ui.selected_vault {
            Some(vault) if listed.contains(&vault) => {
                // A folder that is gone: the whole vault.
                let folder_gone = match self.ui.selected_folder {
                    FolderFilter::Folder(f) => !self
                        .ui
                        .vaults
                        .iter()
                        .any(|v| v.summary.id == vault && v.folders.iter().any(|x| x.id == f)),
                    _ => false,
                };
                if folder_gone {
                    self.ui.selected_folder = FolderFilter::All;
                    self.ui.rows.clear();
                    return vec![Followup::LoadList];
                }
                Vec::new()
            }
            // None yet, or left: the first vault.
            _ => {
                let first = self.ui.vaults.first().map(|v| v.summary.id);
                self.ui.selected_vault = first;
                self.ui.selected_folder = FolderFilter::All;
                self.ui.rows.clear();
                if self.ui.query.is_empty() {
                    self.ui.selected_entry = None;
                }
                first.map(|_| Followup::LoadList).into_iter().collect()
            }
        }
    }

    pub(super) fn load_list(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (token, core, vault, folder) = {
            let mut c = Self::guard(this);
            let Some(vault) = c.ui.selected_vault else {
                return;
            };
            let Some(token) = c.loads.start(LoadKind::List) else {
                return;
            };
            (token, c.node.core().clone(), vault, c.ui.selected_folder)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.entry().list(vault, folder),
            move |c| c.loads.end(LoadKind::List, token),
            move |c, result| c.apply_list(vault, folder, result),
        );
    }

    fn apply_list(
        &mut self,
        vault: VaultId,
        folder: FolderFilter,
        result: Result<Vec<EntrySummary>>,
    ) -> Vec<Followup> {
        // The selection changed while it loaded: the load of the new one follows.
        if self.ui.selected_vault != Some(vault) || self.ui.selected_folder != folder {
            return Vec::new();
        }
        match result {
            Ok(rows) => self.ui.rows = rows,
            Err(Error::Locked) => {}
            // This session can no longer read the vault (left): the vault list moves on.
            Err(Error::NotFound) => {
                self.ui.rows.clear();
                return vec![Followup::ReloadVaults];
            }
            Err(e) => self.ui.toast = Some(format!("Could not load the items: {e}")),
        }
        Vec::new()
    }

    pub(super) fn load_search(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (token, core, query) = {
            let mut c = Self::guard(this);
            if c.ui.query.is_empty() {
                return;
            }
            let Some(token) = c.loads.start(LoadKind::Search) else {
                return;
            };
            (token, c.node.core().clone(), c.ui.query.clone())
        };
        let asked = query.clone();
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.search(&query),
            move |c| c.loads.end(LoadKind::Search, token),
            move |c, result| {
                // A result of an older query: the search of the current one follows.
                if c.ui.query != asked {
                    return Vec::new();
                }
                match result {
                    Ok(found) => c.ui.results = found,
                    Err(Error::Locked) => {}
                    Err(e) => c.ui.toast = Some(format!("Could not search: {e}")),
                }
                Vec::new()
            },
        );
    }

    pub(super) fn load_diagnostics(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (token, core) = {
            let mut c = Self::guard(this);
            let Some(token) = c.loads.start(LoadKind::Diagnostics) else {
                return;
            };
            (token, c.node.core().clone())
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.diagnostics(),
            move |c| c.loads.end(LoadKind::Diagnostics, token),
            |c, result| {
                match result {
                    Ok(d) => c.ui.diagnostics = Some(d),
                    // R35: a lock raced the call.
                    Err(Error::Locked) => {}
                    // A background check: the window keeps what it showed.
                    Err(e) => eprintln!("p2pass-desktop: the diagnostics failed: {e}"),
                }
                Vec::new()
            },
        );
    }

    pub(super) fn load_status(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (token, node, asked) = {
            let mut c = Self::guard(this);
            let Some(token) = c.loads.start(LoadKind::Status) else {
                return;
            };
            (token, c.node.clone(), c.status_events)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || read_status(&node),
            move |c| c.loads.end(LoadKind::Status, token),
            move |c, (lan_blocked, status)| {
                c.apply_status(asked, lan_blocked, status, Instant::now())
            },
        );
    }

    /// R34: one timer per `Syncing` transition. When it ends, the window renders again, and the
    /// status line shows the slow-sync text if the vault still syncs since then. Not
    /// epoch-guarded: a render is harmless in any session. The sleep is built inside the async
    /// block, on a runtime worker (a sleep built outside the runtime panics).
    pub(super) fn slow_sync_timer(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let after = Self::guard(this).slow_sync_after;
        let ctl = Arc::downgrade(this);
        rt.spawn_ui(async move { tokio::time::sleep(after).await }, move |()| {
            let Some(ctl) = ctl.upgrade() else {
                return;
            };
            let hook = Self::guard(&ctl).on_change.clone();
            if let Some(hook) = hook {
                hook();
            }
        });
    }
}

/// The per-vault sync state, kept across sessions.
pub type SyncMap = HashMap<VaultId, VaultSync>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_api::PeerId;

    const SLOW: Duration = Duration::from_secs(120);

    fn member(peer: u8, name: Option<&str>) -> MemberInfo {
        MemberInfo {
            peer: PeerId([peer; 32]),
            name: name.map(Into::into),
            is_self: false,
        }
    }

    /// R34, with explicit instants.
    #[test]
    fn slow_sync_detail_after_two_minutes_of_syncing() {
        let since = Instant::now();
        let at = |secs: u64| since + Duration::from_secs(secs);
        let detail = |status: &SyncStatus, since: Option<Instant>, now: Instant| {
            status_detail(status, since, now, SLOW, Some(true), true)
        };
        assert_eq!(detail(&SyncStatus::Syncing, Some(since), at(0)), None);
        assert_eq!(detail(&SyncStatus::Syncing, Some(since), at(119)), None);
        assert_eq!(
            detail(&SyncStatus::Syncing, Some(since), at(120)),
            Some(SLOW_SYNC_DETAIL)
        );
        assert_eq!(
            detail(&SyncStatus::Syncing, Some(since), at(3600)),
            Some(SLOW_SYNC_DETAIL)
        );
        // No start known, or a `now` before the start: not slow.
        assert_eq!(detail(&SyncStatus::Syncing, None, at(3600)), None);
        assert_eq!(
            detail(&SyncStatus::Syncing, Some(at(10)), since),
            None,
            "a now before the start"
        );
        // Only `Syncing` is slow.
        for status in [
            SyncStatus::InSync,
            SyncStatus::Paused {
                relay_only: vec![member(1, None)],
            },
        ] {
            assert_eq!(detail(&status, Some(since), at(3600)), None, "{status:?}");
        }
    }

    #[test]
    fn no_peers_detail_follows_relay_and_members() {
        let now = Instant::now();
        let detail = |relay: Option<bool>, others: bool| {
            status_detail(&SyncStatus::NoPeers, None, now, SLOW, relay, others)
        };
        assert_eq!(detail(Some(false), false), Some(NO_RELAY_DETAIL));
        assert_eq!(detail(Some(false), true), Some(NO_RELAY_DETAIL));
        assert_eq!(detail(None, true), Some(RELAY_ONLY_DETAIL));
        assert_eq!(detail(Some(true), true), Some(RELAY_ONLY_DETAIL));
        assert_eq!(detail(None, false), None);
        assert_eq!(detail(Some(true), false), None);
    }

    #[test]
    fn status_lines() {
        let line = |status: &SyncStatus, allow: bool| vault_status_vm(status, None, allow);
        assert_eq!(line(&SyncStatus::InSync, false).text, "In sync");
        assert_eq!(line(&SyncStatus::Syncing, false).text, "Syncing…");
        assert_eq!(
            line(&SyncStatus::NoPeers, false).text,
            "No other device online"
        );
        let paused = SyncStatus::Paused {
            relay_only: vec![
                member(1, Some("Mac B")),
                member(0xcd, None),
                member(2, Some("")),
            ],
        };
        assert_eq!(
            line(&paused, false),
            VaultStatusVm {
                text: "Mac B, cdcdcdcd, 02020202 reachable only via relay — sync paused".into(),
                detail: None,
                warning: true,
                show_relay_toggle: true,
                allow_relay: false,
            }
        );
        // Relayed sync on: the toggle shows in any status, so it can be turned off.
        assert!(line(&SyncStatus::InSync, true).show_relay_toggle);
        assert!(!line(&SyncStatus::InSync, false).show_relay_toggle);
    }

    #[test]
    fn row_keys_round_trip() {
        let vault = VaultId([0x5a; 32]);
        let folder = EntryId([0x7b; 16]);
        for key in [
            RowKey::Vault(vault),
            RowKey::Folder(vault, folder),
            RowKey::NoFolder(vault),
            RowKey::Kind(Kind::Secret),
            RowKey::Kind(Kind::Login),
        ] {
            assert_eq!(RowKey::parse(&key.token()), Some(key));
        }
        for bad in ["", "v", "v:zz", "k:99", "x:00", "f:00:00"] {
            assert_eq!(RowKey::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn vault_names_of_one_to_512_bytes() {
        assert_eq!(vault_name_error(""), Some(NAME_EMPTY.into()));
        assert_eq!(vault_name_error("a"), None);
        assert_eq!(vault_name_error(&"é".repeat(256)), None);
        assert_eq!(
            vault_name_error(&"x".repeat(513)),
            Some("This name is too long (513 of 512 bytes).".into())
        );
    }

    #[test]
    fn loads_run_one_at_a_time_and_once_more() {
        let mut loads = Loads::default();
        let first = loads.start(LoadKind::List).expect("a first load starts");
        assert_eq!(loads.start(LoadKind::List), None, "one runs");
        assert_eq!(loads.start(LoadKind::List), None, "still one");
        // Another model is free.
        let search = loads.start(LoadKind::Search).expect("another model starts");
        assert_eq!(loads.end(LoadKind::Search, search), []);
        // A stale token ends nothing.
        assert_eq!(loads.end(LoadKind::List, first + 100), []);
        assert_eq!(loads.end(LoadKind::List, first), [Followup::LoadList]);
        let second = loads.start(LoadKind::List).expect("free again");
        assert_eq!(loads.end(LoadKind::List, second), []);
    }
}
