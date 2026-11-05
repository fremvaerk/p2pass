//! The detail pane and the edit forms (Task 6; spec §7, §8): Login, SshKey, Card, Identity and
//! Passkey; the password generator; Copy and its clipboard clear; the one-time code. The Secret
//! kind (Task 7) has its rows, its form and its files in `secret.rs`; this module calls into it.
//!
//! Reads (R13, R23, R49). Every read of an item is `entry().get` on the blocking pool
//! (`dispatch_blocking_finally`), applied only in the session it started in and only while the
//! item is still the selected one: the detail (on a selection, and when the entries of its vault
//! change), a reveal, a copy and the fill of an edit form. A concealed value is never part of the
//! detail (§7): each reveal reads the item again and keeps the value only in `UiState.revealed`;
//! each copy reads it again too. The detail keeps the one-time code secret while the item shows:
//! the code changes every second.
//!
//! `get` errors (R11). `NotFound` for an item that the list still shows (no usable record):
//! "This item could not be read on this device." and the list reloads; for an item that the list
//! no longer shows (deleted elsewhere): the selection goes. `Schema`, `Storage` and the other
//! errors: the same text. `Locked`: nothing (its `Locked` event shows the lock screen).
//!
//! Copy (SQ15, R17, R49). In the completion of the read, on the UI thread, the value goes to the
//! clipboard and the copy gets a number (`clipboard_copies`). Its clear timer
//! (`Followup::ClipboardTimer`) is a plain `spawn_ui`, not epoch-guarded, so no new session
//! cancels it. When it fires it clears the clipboard only if no newer copy came and the clipboard
//! still holds the copied text; `new_session()` clears at once, with no number check, under the
//! same content condition. The controller keeps a keyed digest of the copied text, not the text.
//!
//! Saves. The fields of an open form live in the window while the user types; Save hands them
//! over (`save_edit`). The title limit (512 bytes, §4.3) is checked before any core call. A new
//! item is `Entry::new(body)` in the form's folder; an edit reads the item again and replaces its
//! body (a passkey: only `rp_name` and `user_name`, SQ12), so the id, the folder and `created_at`
//! stay as stored. A delete asks first (R12: it syncs to every device, and v1 has no restore).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::detail::EntryDetail;
pub(super) use super::detail::{FieldRow, MASK};
use super::folders::folder_label;
use super::{AppController, ConfirmAction, Followup, Modal};
use crate::core_api::{EntryId, EntrySummary, Error, Kind, Transport, VaultId};
use crate::runtime::RtHandle;

pub(super) const BEHIND: &str = "Catching up with your other devices — try again in a moment.";

pub(super) const DELETED: &str = "This item was deleted on another device.";
/// R68: core refused the delete of an item that the list still holds.
pub(super) const DELETE_REFUSED: &str = "This item could not be deleted on this device.";

/// The front dialog when it asks to confirm an action: its title, its text and the button that
/// confirms.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfirmVm {
    pub title: String,
    pub text: String,
    pub confirm: String,
}

/// What the item actions have done so far (tests settle on it, R41): clipboard writes, clear
/// timers that have run, and reads and saves of an item that have ended (in any session). Task 7:
/// the measures of a Secret form started, and its file loads and saves ended.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct EntryStats {
    pub copies: u64,
    pub clear_timers: u64,
    pub gets: u64,
    pub saves: u64,
    pub measures: u64,
    pub files: u64,
}

/// The time now in unix seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The one mapping of a write that core refused to a text ("Core and net-iroh API as built",
/// R85): the global texts of `TooLarge` and `OwnHistoryBehind`, else `what` and "Try again.".
/// No core reason reaches the window (its text is for diagnosis: it goes to stderr).
pub(super) fn write_error(e: &Error, what: &str) -> String {
    match e {
        Error::TooLarge { size, limit } => too_large(*size, *limit),
        Error::OwnHistoryBehind => BEHIND.into(),
        e => {
            eprintln!("p2pass-desktop: {what}: {e}");
            format!("{what}. Try again.")
        }
    }
}

/// The message of an item over the record limit: core's `TooLarge`, and the size meter of a
/// Secret form (R64).
pub(super) fn too_large(size: usize, limit: usize) -> String {
    format!(
        "This item is too large ({} of {} bytes).",
        grouped(size),
        grouped(limit)
    )
}

/// `65536` as "65,536".
pub(super) fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn delete_text(title: &str) -> String {
    let item = if title.is_empty() {
        "this item".to_owned()
    } else {
        format!("“{title}”")
    };
    format!(
        "Delete {item}? It is deleted on every device that has this vault, and it cannot be \
         restored."
    )
}

impl<T: Transport> AppController<T> {
    /// What the item actions have done so far ([`EntryStats`]).
    pub fn entry_stats(&self) -> EntryStats {
        EntryStats {
            copies: self.clipboard_copies,
            clear_timers: self.clear_timers,
            gets: self.entry_gets,
            saves: self.entry_saves,
            measures: self.secret.measures,
            files: self.secret.files,
        }
    }

    /// The detail of the selected item, if its detail is the current one.
    pub(super) fn shown_detail(&self) -> Option<&EntryDetail> {
        self.ui
            .detail
            .as_ref()
            .filter(|d| self.ui.selected_entry == Some(d.entry))
    }

    pub(super) fn is_current(&self, vault: VaultId, entry: EntryId) -> bool {
        self.shown_detail()
            .is_some_and(|d| d.vault == vault && d.entry == entry)
    }

    /// The rows the list shows now: the search results, or the list of the selection.
    fn shown_rows(&self) -> &[EntrySummary] {
        if self.ui.query.is_empty() {
            &self.ui.rows
        } else {
            &self.ui.results
        }
    }

    /// The list row of `entry`, if the list shows it.
    pub(super) fn summary(&self, entry: EntryId) -> Option<&EntrySummary> {
        self.shown_rows().iter().find(|s| s.id == entry)
    }

    /// The name of `folder` in `vault`; none for an id that is not a folder there (ADR 0022: the
    /// item shows under "No folder").
    pub(super) fn folder_name(&self, vault: VaultId, folder: Option<EntryId>) -> Option<String> {
        let folder = folder?;
        let view = self.ui.vaults.iter().find(|v| v.summary.id == vault)?;
        let found = view.folders.iter().find(|f| f.id == folder)?;
        Some(folder_label(&found.name))
    }

    /// The item of the detail once its read has ended: its vault, id, kind and title (Task 8).
    pub(super) fn shown_item(&self) -> Option<(VaultId, EntryId, Kind, &str)> {
        let detail = self.shown_detail()?;
        let view = detail.view.as_ref()?;
        Some((detail.vault, detail.entry, view.kind, &view.title))
    }

    /// The item and vault of the detail, if it has a row `field` that `fits`.
    pub(super) fn row_target(
        &self,
        field: &str,
        fits: impl Fn(&FieldRow) -> bool,
    ) -> Option<(VaultId, EntryId)> {
        let detail = self.shown_detail()?;
        let view = detail.view.as_ref()?;
        view.rows
            .iter()
            .any(|r| r.field == field && fits(r))
            .then_some((detail.vault, detail.entry))
    }

    // --------------------------------------------------------- delete, lost versions

    /// "Delete": the confirmation first (R12: the delete syncs to every device of the vault,
    /// and v1 has no restore). Also for an item whose read failed (R11): only the ids count.
    pub fn delete_entry(&mut self) {
        let Some(detail) = self.shown_detail() else {
            return;
        };
        let (vault, entry) = (detail.vault, detail.entry);
        // R81: not while the item moves to another vault.
        if self.is_moving(vault, entry) {
            return;
        }
        // R60 (m5): an item whose read failed has no view; its list row names it.
        let title = match &detail.view {
            Some(view) => view.title.clone(),
            None => self
                .summary(entry)
                .map(|s| s.title.clone())
                .unwrap_or_default(),
        };
        self.ui.modals.push_front(Modal::Confirm {
            text: delete_text(&title),
            action: ConfirmAction::DeleteEntry { vault, entry },
        });
    }

    /// The front dialog, if it is a confirmation that this window shows (Task 9 adds its own).
    pub fn confirm_vm(&self) -> Option<ConfirmVm> {
        let Modal::Confirm { text, action } = self.ui.modals.front()? else {
            return None;
        };
        let (title, confirm) = match action {
            ConfirmAction::DeleteEntry { .. } => ("Delete item", "Delete"),
            // Task 8.
            ConfirmAction::DeleteFolder { .. } => ("Delete folder", "Delete"),
            ConfirmAction::MoveToVault { .. } => ("Move to vault", "Move"),
            ConfirmAction::LeaveVault(_) => return None,
        };
        Some(ConfirmVm {
            title: title.into(),
            text: text.clone(),
            confirm: confirm.into(),
        })
    }

    /// The confirm button of the front confirmation: the delete of an item, and (Task 8,
    /// `folders.rs`) the delete of a folder and the move of an item to another vault.
    pub fn confirm_modal(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let action = {
            let mut c = Self::guard(this);
            let action = match c.ui.modals.front() {
                // Task 9 confirms its own.
                Some(Modal::Confirm { action, .. })
                    if !matches!(action, ConfirmAction::LeaveVault(_)) =>
                {
                    *action
                }
                _ => return,
            };
            c.ui.modals.pop_front();
            action
        };
        match action {
            ConfirmAction::DeleteEntry { vault, entry } => {
                Self::entry_delete(this, rt, vault, entry)
            }
            ConfirmAction::DeleteFolder { vault, folder } => {
                Self::folder_delete(this, rt, vault, folder);
            }
            ConfirmAction::MoveToVault { from, entry, to } => {
                Self::item_move(this, rt, from, entry, to);
            }
            ConfirmAction::LeaveVault(_) => {}
        }
    }

    /// The confirmed delete of an item.
    fn entry_delete(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId, entry: EntryId) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking(
            this,
            rt,
            move || core.entry().delete(vault, entry),
            move |c, result| {
                match result {
                    // R68: core needs a readable current record to delete; for an item that the
                    // list still holds, `NotFound` means it refused (no tombstone, the row
                    // stays), not that the item is gone.
                    Err(Error::NotFound) if c.in_list_state(vault, entry) => {
                        c.delete_refused(vault, entry);
                    }
                    // Gone (also when another device deleted it first); its `EntriesChanged`
                    // reloads the list.
                    Ok(()) | Err(Error::NotFound) => {
                        if c.ui.selected_entry == Some(entry) {
                            c.ui.deselect_entry();
                        }
                    }
                    Err(Error::Locked) => {}
                    Err(e) => c.ui.toast = Some(format!("Could not delete the item: {e}")),
                }
                Vec::new()
            },
        );
    }

    /// The list state that the controller holds (the list of the selection and the search
    /// results) has `entry` of `vault`. No core call (R45: no extra `entry().list`).
    fn in_list_state(&self, vault: VaultId, entry: EntryId) -> bool {
        self.ui
            .rows
            .iter()
            .chain(&self.ui.results)
            .any(|s| s.vault == vault && s.id == entry)
    }

    /// R68: the text in the item's detail, which stays; a toast when that detail is gone.
    fn delete_refused(&mut self, vault: VaultId, entry: EntryId) {
        let shown = self.ui.selected_entry == Some(entry);
        match self
            .ui
            .detail
            .as_mut()
            .filter(|d| shown && d.vault == vault && d.entry == entry)
        {
            Some(detail) => detail.delete_refused = true,
            None => self.ui.toast = Some(DELETE_REFUSED.into()),
        }
    }

    /// Cancel, or Escape, on the front confirmation.
    pub fn dismiss_modal(&mut self) {
        if matches!(self.ui.modals.front(), Some(Modal::Confirm { .. })) {
            self.ui.modals.pop_front();
        }
    }

    /// "Dismiss" on the lost-version notice (§4.4, SQ27): the lost versions of the item are
    /// stored as dismissed on this device. Core sends no `EntriesChanged` for it, so the rows
    /// (their warning mark) and the detail reload here.
    pub fn dismiss_lost_version(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, vault, entry) = {
            let c = Self::guard(this);
            let Some(d) = c.shown_detail() else {
                return;
            };
            (c.node.core().clone(), d.vault, d.entry)
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || core.entry().dismiss_lost_versions(vault, entry),
            move |c, result| match result {
                Ok(()) => vec![Followup::ReloadRows(vault)],
                Err(Error::Locked) => Vec::new(),
                Err(e) => {
                    c.ui.toast = Some(format!("Could not dismiss the notice: {e}"));
                    Vec::new()
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_group_by_thousands() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(512), "512");
        assert_eq!(grouped(65_536), "65,536");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }
}
