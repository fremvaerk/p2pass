//! Connected apps (browser extension design 2026-11-19 §7.1, §8): the pairing dialog of a browser
//! and "Open in p2pass". The connected-app server (`crate::connect`) calls in through the bridge
//! (`bridge/connect.rs`), on the UI thread.
//!
//! The pairing dialog is a [`Modal::Pairing`]: behind the join requests (R104: they stay in front
//! of everything), in front of the other modals; it shows only while it is the front one, and an
//! answer goes only to the dialog that shows. Its [`PairingReply`] waits in
//! `AppController::pairing`, never in the modal (a modal is `Clone`). The reply goes with its
//! modal: a lock or an event lag (`clear_entry_state`), the server's close (`close_pairing`), a
//! new pairing in its place, or an open on another page than the main window drop it without an
//! answer, which the server takes as Don't Allow. No vault is ticked at the start (design §8).
//!
//! The browser's label is the browser's text: up to 64 UTF-8 bytes of anything. The dialog shows
//! it without control, bidi and other format characters and without white space at its ends
//! ([`shown_label`]); with nothing left, the default name "Chrome".
//!
//! Settings › Connected apps (design §8, ADR 0014), a section of the Settings sheet
//! (`settings.rs`): one row per browser (`ClientKind::Browser`; the texts name Chrome, so a CLI
//! client of ADR 0024 is not listed), in core's order, with its label as the dialog shows it, a
//! check box per vault of the window in sidebar order (ticked: the browser may use it), and
//! "Remove…". The browsers are read (`clients().list()`, on the blocking pool) when the section
//! opens and on each `ClientsChanged` while it shows (a pairing, a change here, a vault leave);
//! the newest read applies. A click on a vault's check box asks for the state opposite to what the
//! box shows; the call on the blocking pool reads the browser's vaults as core has them then,
//! changes only that vault (no write when core already has that state), writes the set
//! (`clients().set_vaults`) and reads the list back (review F1: the shown list can be older than
//! core, as the write's `ClientsChanged` starts a newer read that drops the change's read-back;
//! a set built from the shown list could give back a vault that a change removed, or take away
//! one that it added). One change at a time, so two writes never interleave: a click while one
//! runs does nothing.
//! "Remove…" asks first (`ConfirmAction::RemoveClient`: "Remove Chrome (*label*)? It must connect
//! again before it can fill."); its confirm runs `clients().remove` and the read-back. Core sends
//! `ClientsChanged` after each change, and the connected-app server then tells the browser
//! (`AclChanged`, `Unpaired`). The section is sheet state: a new session empties it (R50).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::settings::SettingsSection;
use super::vaults::{RowKey, vault_label};
use super::{AppController, ConfirmAction, Followup, Modal, Page};
use crate::connect::{PairingId, PairingReply};
use crate::core_api::{
    ClientApi, ClientId, ClientInfo, ClientKind, EntryId, Error, Result, Transport, VaultId,
};
use crate::runtime::RtHandle;

/// The title of the pairing dialog (design §8).
const PAIRING_TITLE: &str = "Connect Chrome?";
/// The name the dialog shows for a label with nothing left to show (the popup's default name).
const DEFAULT_LABEL: &str = "Chrome";
/// Settings › Connected apps with no browser (design §8, the designer's call).
const NO_BROWSER: &str = "No browser is connected.";
const LOADING: &str = "Loading…";
const LOAD_FAILED: &str = "Could not load the connected apps.";
const CHANGE_FAILED: &str = "Could not change the connected apps. Try again.";

/// One browser of Settings › Connected apps: its id, its label as the window shows it, and every
/// vault of the window in sidebar order, with its name and whether the browser may use it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ClientRowVm {
    pub id: ClientId,
    pub label: String,
    pub vaults: Vec<(VaultId, String, bool)>,
}

/// Settings › Connected apps as the window shows it.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct ConnectedAppsVm {
    pub rows: Vec<ClientRowVm>,
    /// While loading, with no browser, or after a failure; else empty.
    pub message: String,
}

/// Settings › Connected apps in the open sheet (`SettingsSheet::apps`).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct ConnectedAppsState {
    /// The browsers of the newest read that ended, in core's order; `None` until the first.
    pub clients: Option<Vec<ClientInfo>>,
    /// The number of the newest read (`AppsTrack`): an older one that ends later is dropped.
    pub read: u64,
    /// The newest read failed, or ended with no result.
    pub read_failed: bool,
    /// The last change (a tick, a remove) failed.
    pub change_failed: bool,
}

/// The counters of Settings › Connected apps (`AppController::connected_apps`). Not session
/// state: a change ends in any session.
#[derive(Default)]
pub(super) struct AppsTrack {
    /// The number of the last read started (a read-back of a change too). Never reset.
    reads: u64,
    /// A change of a browser's vaults runs.
    setting: bool,
}

/// `vault` in the vaults of `client` (`want`) or out of them, the other vaults as core has them
/// now. No write when core already has it so. `NotFound` for a browser that is gone.
fn set_client_vault(
    clients: &ClientApi<'_>,
    client: ClientId,
    vault: VaultId,
    want: bool,
) -> Result<()> {
    let mut vaults = clients.get(client)?.ok_or(Error::NotFound)?.vaults;
    let changed = if want {
        vaults.insert(vault)
    } else {
        vaults.remove(&vault)
    };
    if !changed {
        return Ok(());
    }
    let vaults: Vec<VaultId> = vaults.into_iter().collect();
    clients.set_vaults(client, &vaults)
}

/// The confirmation of "Remove…" for the browser `label` (design §8).
fn remove_text(label: &str) -> String {
    format!(
        "Remove Chrome ({})? It must connect again before it can fill.",
        shown_label(label)
    )
}

/// The pairing dialog as the window shows it: the vaults in sidebar order, each with its name
/// and whether it is ticked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PairingVm {
    pub title: String,
    pub text: String,
    pub vaults: Vec<(VaultId, String, bool)>,
}

/// The sentence of the dialog for the browser `label` (design §8).
fn pairing_text(label: &str) -> String {
    format!(
        "Chrome ({}) wants to connect to p2pass.",
        shown_label(label)
    )
}

/// `label` as the dialog shows it: without the characters of [`is_hidden`], then without white
/// space at its ends; [`DEFAULT_LABEL`] when nothing is left.
fn shown_label(label: &str) -> String {
    let kept: String = label.chars().filter(|&c| !is_hidden(c)).collect();
    match kept.trim() {
        "" => DEFAULT_LABEL.to_owned(),
        text => text.to_owned(),
    }
}

/// A character that the label must not bring into the window: a control character (Unicode Cc:
/// U+0000–U+001F, U+007F–U+009F), a format character (Unicode Cf: the bidi marks, embeddings,
/// overrides and isolates, the zero-width characters, the byte order mark, the tags and the
/// others below), or the line and paragraph separators (U+2028, U+2029). The Cf list is that of
/// Unicode 16.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Soft hyphen.
            '\u{00AD}'
            // Arabic number signs, the Arabic letter mark, the end of ayah, the Syriac
            // abbreviation mark, the Arabic marks above.
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            // Mongolian vowel separator.
            | '\u{180E}'
            // Zero width space, non-joiner, joiner; left-to-right and right-to-left marks.
            | '\u{200B}'..='\u{200F}'
            // Line and paragraph separators (Zl, Zp).
            | '\u{2028}'..='\u{2029}'
            // Bidi embeddings and overrides (LRE, RLE, PDF, LRO, RLO).
            | '\u{202A}'..='\u{202E}'
            // Word joiner, invisible operators, bidi isolates (LRI, RLI, FSI, PDI), the
            // deprecated format characters.
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            // Byte order mark (zero width no-break space).
            | '\u{FEFF}'
            // Interlinear annotation.
            | '\u{FFF9}'..='\u{FFFB}'
            // Kaithi number signs.
            | '\u{110BD}'
            | '\u{110CD}'
            // Egyptian hieroglyph format controls.
            | '\u{13430}'..='\u{1343F}'
            // Shorthand format controls.
            | '\u{1BCA0}'..='\u{1BCA3}'
            // Musical symbol beam and slur controls.
            | '\u{1D173}'..='\u{1D17A}'
            // Language tag and the tag characters.
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
        )
}

impl<T: Transport> AppController<T> {
    /// The server asks the user (`ConnectUi::ask_pairing`): the dialog of `id` for the browser
    /// `label`, nothing ticked, behind the join requests and in front of the other modals. It
    /// replaces a pairing dialog that is still there (the server's close of an older dialog can
    /// come after the next one), whose reply goes without an answer. Off the main window (a lock
    /// came after the server's check) no dialog opens, and `reply` goes without an answer. The
    /// bridge then brings the window forward.
    pub fn open_pairing(
        &mut self,
        id: PairingId,
        label: String,
        reply: PairingReply,
    ) -> Vec<Followup> {
        if self.ui.page != Page::Main {
            return Vec::new();
        }
        self.remove_pairing();
        let at = self
            .ui
            .modals
            .iter()
            .rposition(|m| matches!(m, Modal::JoinConfirm { .. }))
            .map_or(0, |i| i + 1);
        self.ui.modals.insert(
            at,
            Modal::Pairing {
                id,
                label,
                ticked: BTreeSet::new(),
            },
        );
        self.pairing = Some((id, reply));
        Vec::new()
    }

    /// A click on the check box of `vault` in the dialog that shows: ticked becomes unticked and
    /// the other way. A vault that the window does not list changes nothing.
    pub fn toggle_pairing_vault(&mut self, vault: VaultId) {
        if !self.ui.vaults.iter().any(|v| v.summary.id == vault) {
            return;
        }
        if let Some(Modal::Pairing { ticked, .. }) = self.ui.modals.front_mut()
            && !ticked.remove(&vault)
        {
            ticked.insert(vault);
        }
    }

    /// "Allow" (`allow`) or "Don't Allow" (also Escape) on the dialog that shows: the answer goes
    /// to the server, with the ticked vaults that the window still lists, and the dialog goes.
    /// With no pairing dialog in front, nothing happens.
    pub fn answer_pairing(&mut self, allow: bool) {
        let Some(Modal::Pairing { id, ticked, .. }) = self.ui.modals.front() else {
            return;
        };
        let id = *id;
        let vaults: Vec<VaultId> = ticked
            .iter()
            .copied()
            .filter(|v| self.ui.vaults.iter().any(|view| view.summary.id == *v))
            .collect();
        self.ui.modals.pop_front();
        self.note_front(Instant::now());
        // The reply goes with its modal; it is always this dialog's.
        if let Some((open, reply)) = self.pairing.take()
            && open == id
        {
            if allow {
                reply.allow(vaults);
            } else {
                reply.deny();
            }
        }
    }

    /// The server closes the dialog `id` (its time ran out, the browser's connection closed or it
    /// cancelled): it goes, and its reply with it, without an answer. Another id changes nothing.
    pub fn close_pairing(&mut self, id: PairingId) {
        let open = self
            .ui
            .modals
            .iter()
            .any(|m| matches!(m, Modal::Pairing { id: shown, .. } if *shown == id));
        if open || self.pairing.as_ref().is_some_and(|(p, _)| *p == id) {
            self.remove_pairing();
        }
    }

    /// The pairing dialog, its reply too, goes without an answer.
    fn remove_pairing(&mut self) {
        self.ui
            .modals
            .retain(|m| !matches!(m, Modal::Pairing { .. }));
        self.note_front(Instant::now());
        self.pairing = None;
    }

    /// The pairing dialog, while it is the front modal: the title, the sentence with the cleaned
    /// label, and every vault of the window in sidebar order with its tick.
    pub fn pairing_vm(&self) -> Option<PairingVm> {
        let Some(Modal::Pairing { label, ticked, .. }) = self.ui.modals.front() else {
            return None;
        };
        Some(PairingVm {
            title: PAIRING_TITLE.into(),
            text: pairing_text(label),
            vaults: self
                .ui
                .vaults
                .iter()
                .map(|v| {
                    let id = v.summary.id;
                    (id, vault_label(&v.summary.name), ticked.contains(&id))
                })
                .collect(),
        })
    }

    // ------------------------------------------------------- Settings › Connected apps

    /// Settings › Connected apps shows: the sheet is open on it.
    fn connected_apps_shown(&self) -> bool {
        self.ui
            .settings
            .as_ref()
            .is_some_and(|s| s.section == SettingsSection::ConnectedApps)
    }

    /// `CoreEvent::ClientsChanged`: a new read of the browsers while the section shows.
    pub(super) fn on_clients_changed(&self) -> Vec<Followup> {
        if self.connected_apps_shown() {
            vec![Followup::ConnectedApps]
        } else {
            Vec::new()
        }
    }

    /// `Followup::ConnectedApps` (the section opens, a `ClientsChanged`): the browsers
    /// (`clients().list()`) on the blocking pool, while the section shows.
    pub(super) fn load_connected_apps(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, token) = {
            let mut c = Self::guard(this);
            if !c.connected_apps_shown() {
                return;
            }
            let Some(token) = c.next_apps_read() else {
                return;
            };
            (c.node.core().clone(), token)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.clients().list(),
            move |c| c.apps_read_ended(token),
            move |c, result| {
                c.show_clients(token, result);
                Vec::new()
            },
        );
    }

    /// A new read number, now the newest of the open sheet; `None` with no sheet.
    fn next_apps_read(&mut self) -> Option<u64> {
        let sheet = self.ui.settings.as_mut()?;
        self.connected_apps.reads += 1;
        sheet.apps.read = self.connected_apps.reads;
        Some(self.connected_apps.reads)
    }

    /// The section's state while read `token` is the newest.
    fn apps_state(&mut self, token: u64) -> Option<&mut ConnectedAppsState> {
        self.ui
            .settings
            .as_mut()
            .map(|s| &mut s.apps)
            .filter(|apps| apps.read == token)
    }

    /// The end of read `token`, in every completion (R59 shape): it runs before the result
    /// applies and sets the failure, which a result then replaces. So a read that ends with no
    /// result (a panic) says "Could not load the connected apps." instead of "Loading…".
    fn apps_read_ended(&mut self, token: u64) -> Vec<Followup> {
        if let Some(apps) = self.apps_state(token) {
            apps.read_failed = true;
        }
        Vec::new()
    }

    /// The browsers of read `token`, while it is the newest.
    fn show_clients(&mut self, token: u64, result: Result<Vec<ClientInfo>>) {
        let Some(apps) = self.apps_state(token) else {
            return;
        };
        match result {
            Ok(clients) => {
                apps.clients = Some(
                    clients
                        .into_iter()
                        .filter(|c| c.kind == ClientKind::Browser)
                        .collect(),
                );
                apps.read_failed = false;
            }
            Err(e) => {
                eprintln!("p2pass-desktop: could not read the connected apps: {e}");
                apps.read_failed = true;
            }
        }
    }

    /// The browser `client` of the last read, if the section lists it.
    fn listed_client(&self, client: ClientId) -> Option<&ClientInfo> {
        self.ui
            .settings
            .as_ref()?
            .apps
            .clients
            .as_ref()?
            .iter()
            .find(|c| c.id == client)
    }

    /// A click (or Space) on the check box of `vault` in the row of the browser `client`: the
    /// browser gets the state opposite to what the box shows (`want`). In one call on the blocking
    /// pool, `vault` goes in or out of the browser's vaults as core has them then
    /// ([`set_client_vault`]; a shown list that is older than core changes nothing else), and the
    /// list is read back. Nothing while a change runs, off the section, for a vault that the window
    /// does not list or a browser that the section does not list. The end of the call (in any
    /// session) frees the next change.
    pub fn toggle_client_vault(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        client: ClientId,
        vault: VaultId,
    ) {
        let (core, token, want) = {
            let mut guard = Self::guard(this);
            let c = &mut *guard;
            if c.connected_apps.setting
                || !c.connected_apps_shown()
                || !c.ui.vaults.iter().any(|v| v.summary.id == vault)
            {
                return;
            }
            let Some(info) = c.listed_client(client) else {
                return;
            };
            let want = !info.vaults.contains(&vault);
            let Some(token) = c.next_apps_read() else {
                return;
            };
            c.connected_apps.setting = true;
            if let Some(sheet) = c.ui.settings.as_mut() {
                sheet.apps.change_failed = false;
            }
            (c.node.core().clone(), token, want)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let clients = core.clients();
                let set = set_client_vault(&clients, client, vault, want);
                (set, clients.list())
            },
            move |c| {
                c.connected_apps.setting = false;
                c.apps_read_ended(token)
            },
            move |c, (set, list)| {
                c.apply_client_change(Some(token), set, list);
                Vec::new()
            },
        );
    }

    /// A change of a browser's vaults runs (tests settle on its end: the read that its
    /// `ClientsChanged` starts can show the change before the call itself ends).
    pub fn connected_apps_setting(&self) -> bool {
        self.connected_apps.setting
    }

    /// "Remove…" of the browser `client`: the confirmation first, with its label as the section
    /// shows it (design §8). A browser that the section does not list asks nothing.
    pub fn remove_client_prompt(&mut self, client: ClientId) {
        let Some(info) = self.listed_client(client) else {
            return;
        };
        let text = remove_text(&info.label);
        self.push_prompt(Modal::Confirm {
            text,
            action: ConfirmAction::RemoveClient(client),
        });
    }

    /// The confirmed remove of `client` (`confirm_modal`): `clients().remove` (its token stops
    /// working), and the list read back, in one call on the blocking pool.
    pub(super) fn remove_client(this: &Arc<Mutex<Self>>, rt: &RtHandle, client: ClientId) {
        let (core, token) = {
            let mut c = Self::guard(this);
            let token = c.next_apps_read();
            if let Some(sheet) = c.ui.settings.as_mut() {
                sheet.apps.change_failed = false;
            }
            (c.node.core().clone(), token)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let clients = core.clients();
                let removed = clients.remove(client);
                (removed, clients.list())
            },
            move |c| token.map_or_else(Vec::new, |token| c.apps_read_ended(token)),
            move |c, (removed, list)| {
                c.apply_client_change(token, removed, list);
                Vec::new()
            },
        );
    }

    /// The result of a change of the connected apps, and its read-back (read `token`). A failure
    /// says so in the section; not `Locked` (a lock raced the change: its event takes the sheet)
    /// and not `NotFound` (the browser or a vault went meanwhile: the read-back shows what core
    /// has).
    fn apply_client_change(
        &mut self,
        token: Option<u64>,
        change: Result<()>,
        list: Result<Vec<ClientInfo>>,
    ) {
        match change {
            Ok(()) | Err(Error::Locked | Error::NotFound) => {}
            Err(e) => {
                eprintln!("p2pass-desktop: could not change a connected app: {e}");
                if let Some(sheet) = self.ui.settings.as_mut() {
                    sheet.apps.change_failed = true;
                }
            }
        }
        if let Some(token) = token {
            self.show_clients(token, list);
        }
    }

    /// Settings › Connected apps as the window shows it: a row per browser of the last read, with
    /// its cleaned label and every vault of the window in sidebar order; the message while
    /// loading, with no browser and after a failure.
    pub(super) fn connected_apps_vm(&self, apps: &ConnectedAppsState) -> ConnectedAppsVm {
        let rows = apps
            .clients
            .iter()
            .flatten()
            .map(|client| ClientRowVm {
                id: client.id,
                label: shown_label(&client.label),
                vaults: self
                    .ui
                    .vaults
                    .iter()
                    .map(|v| {
                        let id = v.summary.id;
                        (
                            id,
                            vault_label(&v.summary.name),
                            client.vaults.contains(&id),
                        )
                    })
                    .collect(),
            })
            .collect();
        let message = if apps.change_failed {
            CHANGE_FAILED
        } else if apps.read_failed {
            LOAD_FAILED
        } else {
            match &apps.clients {
                None => LOADING,
                Some(clients) if clients.is_empty() => NO_BROWSER,
                Some(_) => "",
            }
        };
        ConnectedAppsVm {
            rows,
            message: message.into(),
        }
    }

    /// "Open in p2pass" (`OpenEntry`, design §8): `entry` is selected in `vault`, as a click in
    /// the list does. The list shows the whole vault: the search and the kind filter go, so the
    /// row shows. Only on the main window; the bridge then brings the window forward.
    pub fn open_entry(&mut self, vault: VaultId, entry: EntryId) -> Vec<Followup> {
        if self.ui.page != Page::Main {
            return Vec::new();
        }
        let mut followups = self.select(RowKey::Vault(vault));
        self.ui.selected_kind = None;
        self.show_entry(vault, entry);
        followups.push(Followup::LoadDetail);
        followups
    }
}

#[cfg(test)]
mod tests {
    use super::{is_hidden, shown_label};

    /// Every code point that the Task 5 carry-forward names is hidden; letters, digits, emoji,
    /// right-to-left letters and the ordinary spaces are not.
    #[test]
    fn the_named_code_points_are_hidden() {
        let named = (0x00..=0x1F)
            .chain(0x7F..=0x9F)
            .chain([0x200E, 0x200F, 0x061C])
            .chain(0x202A..=0x202E)
            .chain(0x2066..=0x2069);
        for code in named {
            let c = char::from_u32(code).unwrap();
            assert!(is_hidden(c), "U+{code:04X}");
        }
        for c in [
            'a', 'Z', '7', 'ü', '💻', 'ע', ' ', '\u{00A0}', '\u{3000}', '\u{FE0F}',
        ] {
            assert!(!is_hidden(c), "{c:?}");
        }
    }

    #[test]
    fn white_space_at_the_ends_goes_and_an_empty_label_is_the_default() {
        assert_eq!(shown_label("\u{3000} Work laptop \u{00A0}"), "Work laptop");
        assert_eq!(shown_label("a  b"), "a  b");
        assert_eq!(shown_label(" \u{200B} "), "Chrome");
    }
}
