//! Folders and "Move to vault…" (Task 8; ADR 0022, spec §4.3, §8).
//!
//! A folder is an ordinary entry of its vault (`EntryBody::Folder { name }`), and an item names
//! its folder in `Entry.folder`. Core has no folder calls, so:
//!
//! - create: `entry().save(vault, Entry::new(Folder { name }))`;
//! - rename: `get`, the new `name`, `save`; a folder that another device deleted meanwhile says
//!   so (R69);
//! - delete: `entry().delete(vault, folder)` after a confirmation (R12): one tombstone. Its items
//!   are not rewritten; they show under "No folder" (ADR 0022). When it was the selected row,
//!   the vault's "All items" shows (R73);
//! - file an item: `get`, the new `folder`, `save` (one record of the item). A drop of a list row
//!   on a sidebar row of the same vault does it (R71), and the Folder picker of an edit form on
//!   Save (R70: `write` in `entries.rs`).
//!
//! A name (R69) is stored as typed. An empty or blank name, or one over 512 bytes, is refused
//! with its message before any core call. Two folders may have the same name (ADR 0022).
//!
//! "Move to vault…" (R72, §4.3) is not a folder operation. Its picker lists every other vault of
//! this session, a target gives the confirmation, and only the confirm runs
//! `entry().move_to_vault`: one transaction writes the item with a new id and no folder into the
//! target and a tombstone into the source. Then the target vault and the new item show, if the
//! action generation is still the one of the confirm (R53). Core refuses a folder (`Schema`), so
//! a folder has no "Move to vault…".
//!
//! Every write runs on the blocking pool (`dispatch_blocking`, R23) and applies only in the
//! session it started in (R13).

use std::sync::{Arc, Mutex};

use super::entries::{DELETED, write_error};
use super::vaults::{NO_FOLDER, vault_label};
use super::{AppController, ConfirmAction, Followup, Modal, RowKey};
use crate::core_api::{
    Core, Entry, EntryBody, EntryId, EntrySummary, Error, Folder, FolderFilter, FolderSummary,
    Kind, NAME_LIMIT, Result, Transport, VaultId,
};
use crate::runtime::RtHandle;

const NAME_EMPTY: &str = "Enter a folder name.";
const NAME_LONG: &str = "A folder name can have at most 512 bytes.";
const FOLDER_DELETED: &str = "This folder was deleted on another device.";
/// R84: core refused the delete of a folder that is still listed.
const DELETE_REFUSED: &str = "This folder could not be deleted on this device.";

/// The "New folder" or "Rename folder" sheet (R69).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FolderSheet {
    pub vault: VaultId,
    /// `None`: a new folder; else the folder to rename.
    pub folder: Option<EntryId>,
    /// The name the field starts with: empty for a new folder.
    pub name: String,
    /// The message under the field.
    pub error: Option<String>,
    /// A save runs (R58: the sheet stays until it ends).
    pub busy: bool,
    /// The controller numbers each sheet it opens: the end of a save frees only its own sheet
    /// (R59).
    pub generation: u64,
}

/// The folder sheet as the window shows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FolderSheetVm {
    /// "New folder" or "Rename folder".
    pub title: String,
    pub name: String,
    pub error: Option<String>,
    pub busy: bool,
}

/// R81, R86: the move to another vault that runs: the item, and the number of that move (unique
/// for the app's run, so the end of an older move never ends a newer one).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PendingMove {
    pub vault: VaultId,
    pub entry: EntryId,
    pub serial: u64,
}

/// The target picker of "Move to vault…": the item and its vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MoveSheet {
    pub from: VaultId,
    pub entry: EntryId,
    pub title: String,
}

/// A vault that an item can move to; `label` is its name (from another device: plain text that
/// elides).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MoveTarget {
    pub vault: VaultId,
    pub label: String,
}

/// The target picker as the window shows it: the line over the vaults, and the vaults.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MoveSheetVm {
    pub text: String,
    pub targets: Vec<MoveTarget>,
}

/// One choice of the Folder picker of an edit form (R70): "No folder" (`None`) or a folder of
/// the form's vault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FolderChoice {
    pub folder: Option<EntryId>,
    pub label: String,
}

/// Why a folder save or delete wrote nothing.
enum FolderFailure {
    Core(Error),
    /// R69: the folder to rename is gone (deleted, maybe on another device).
    Deleted,
    /// R84: core refused the delete (`NotFound`) of a folder that is still listed: it has no
    /// readable record on this device.
    Refused,
}

/// A folder's name as the window shows it: an empty name (another client can store one) shows
/// as "Unnamed folder".
pub(super) fn folder_label(name: &str) -> String {
    if name.is_empty() {
        "Unnamed folder".into()
    } else {
        name.into()
    }
}

/// R69: the message for a name that the controller refuses, if any.
fn name_error(name: &str) -> Option<&'static str> {
    if name.trim().is_empty() {
        Some(NAME_EMPTY)
    } else if name.len() > NAME_LIMIT {
        Some(NAME_LONG)
    } else {
        None
    }
}

/// The message of a folder save that failed. `Schema`: core refused the name, which is the
/// sheet's own message. Only the read of a rename says that the folder is gone (`Deleted`); a
/// `NotFound` of the save has the sheet's generic text (R85).
fn folder_error(failure: &FolderFailure) -> String {
    match failure {
        FolderFailure::Deleted => FOLDER_DELETED.into(),
        FolderFailure::Core(Error::Schema(_)) => NAME_LONG.into(),
        FolderFailure::Refused => DELETE_REFUSED.into(),
        FolderFailure::Core(e) => write_error(e, "Could not save the folder"),
    }
}

/// An item title in a sentence: “GitHub”, or "this item" for an empty title.
fn item_name(title: &str) -> String {
    if title.is_empty() {
        "this item".into()
    } else {
        format!("“{title}”")
    }
}

/// The confirmation of a move (the brief's text). The vault names are as the sidebar shows them.
fn move_text(title: &str, target: &str, source: &str) -> String {
    format!(
        "Move {} to {target}? This re-encrypts the item under the other vault's key and changes \
         which devices hold it. After sync, devices that hold only {source} normally no longer \
         show the item. Earlier versions stay in {source}'s history.",
        item_name(title)
    )
}

/// The delete on the blocking pool (R84). Core needs a readable current record to write the
/// tombstone, so its `NotFound` is either "gone" (deleted, maybe on another device) or a refusal;
/// a read of the folders of `vault` tells them apart.
fn delete_folder_record(
    core: &Core,
    vault: VaultId,
    folder: EntryId,
) -> std::result::Result<(), FolderFailure> {
    match core.entry().delete(vault, folder) {
        Err(Error::NotFound) => match core.entry().folders(vault) {
            Ok(listed) if listed.iter().any(|f| f.id == folder) => Err(FolderFailure::Refused),
            Ok(_) | Err(Error::NotFound) => Ok(()),
            Err(e) => Err(FolderFailure::Core(e)),
        },
        result => result.map_err(FolderFailure::Core),
    }
}

/// The rename on the blocking pool: the folder read again, its new name, one save.
fn rename(
    core: &Core,
    vault: VaultId,
    folder: EntryId,
    name: String,
) -> std::result::Result<EntryId, FolderFailure> {
    let mut entry = match core.entry().get(vault, folder) {
        Ok(entry) if !entry.deleted => entry,
        Ok(_) | Err(Error::NotFound) => return Err(FolderFailure::Deleted),
        Err(e) => return Err(FolderFailure::Core(e)),
    };
    let EntryBody::Folder(f) = &mut entry.body else {
        return Err(FolderFailure::Deleted);
    };
    f.name = name;
    core.entry()
        .save(vault, &entry)
        .map_err(FolderFailure::Core)
}

/// R71: one record of `entry` in `folder` (the item read again, its new folder, one save); no
/// write when the stored item is in `folder` already.
fn file_in(core: &Core, vault: VaultId, entry: EntryId, folder: Option<EntryId>) -> Result<()> {
    let mut stored = core.entry().get(vault, entry)?;
    if stored.folder == folder {
        return Ok(());
    }
    stored.folder = folder;
    core.entry().save(vault, &stored).map(|_| ())
}

impl<T: Transport> AppController<T> {
    // ------------------------------------------------------------------- the folder sheet

    /// "New folder…" of a vault row: the sheet with an empty name.
    pub fn open_new_folder(&mut self, vault: VaultId) {
        if self.ui.vaults.iter().any(|v| v.summary.id == vault) {
            self.open_folder_sheet(vault, None, String::new());
        }
    }

    /// "Rename folder…" of a folder row: the sheet with the folder's name.
    pub fn open_rename_folder(&mut self, vault: VaultId, folder: EntryId) {
        if let Some(name) = self.folder_of(vault, folder).map(|f| f.name.clone()) {
            self.open_folder_sheet(vault, Some(folder), name);
        }
    }

    fn open_folder_sheet(&mut self, vault: VaultId, folder: Option<EntryId>, name: String) {
        // R58: a sheet whose save runs stays until the save ends.
        if self.ui.folder_sheet.as_ref().is_some_and(|s| s.busy) {
            return;
        }
        self.folder_sheets += 1;
        self.ui.folder_sheet = Some(FolderSheet {
            vault,
            folder,
            name,
            error: None,
            busy: false,
            generation: self.folder_sheets,
        });
    }

    /// Cancel, or Escape: the sheet closes. R58: nothing happens while its save runs (the window
    /// disables the button too).
    pub fn cancel_folder_sheet(&mut self) {
        if self.ui.folder_sheet.as_ref().is_some_and(|s| !s.busy) {
            self.ui.folder_sheet = None;
        }
    }

    /// "Save" of the sheet with the typed name: `create_folder` or `rename_folder`.
    pub fn save_folder(this: &Arc<Mutex<Self>>, rt: &RtHandle, name: String) {
        let target = Self::guard(this)
            .ui
            .folder_sheet
            .as_ref()
            .map(|s| (s.vault, s.folder));
        match target {
            Some((vault, None)) => Self::create_folder(this, rt, vault, name),
            Some((vault, Some(folder))) => Self::rename_folder(this, rt, vault, folder, name),
            None => {}
        }
    }

    /// A new folder `name` in `vault`, from the open "New folder" sheet of `vault`. R69: a name
    /// that the controller refuses shows its message, and no core call runs. On success the sheet
    /// closes; the folder shows when the vault list reloads (its `EntriesChanged`).
    pub fn create_folder(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId, name: String) {
        let Some((core, generation)) = Self::guard(this).start_folder_save(vault, None, &name)
        else {
            return;
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let entry = Entry::new(EntryBody::Folder(Folder { name }));
                core.entry()
                    .save(vault, &entry)
                    .map_err(FolderFailure::Core)
            },
            move |c| c.folder_save_ended(generation),
            move |c, result| c.apply_folder_save(generation, result),
        );
    }

    /// The new name of `folder`, from its open "Rename folder" sheet; checked as for a new
    /// folder (R69).
    pub fn rename_folder(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        vault: VaultId,
        folder: EntryId,
        name: String,
    ) {
        let Some((core, generation)) =
            Self::guard(this).start_folder_save(vault, Some(folder), &name)
        else {
            return;
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || rename(&core, vault, folder, name),
            move |c| c.folder_save_ended(generation),
            move |c, result| c.apply_folder_save(generation, result),
        );
    }

    /// The open sheet of `vault` and `folder` with no save running: `name` is checked (R69); a
    /// name that core takes makes the sheet busy and gives what the save needs.
    fn start_folder_save(
        &mut self,
        vault: VaultId,
        folder: Option<EntryId>,
        name: &str,
    ) -> Option<(Core, u64)> {
        let core = self.node.core().clone();
        let sheet = self
            .ui
            .folder_sheet
            .as_mut()
            .filter(|s| s.vault == vault && s.folder == folder && !s.busy)?;
        sheet.error = name_error(name).map(str::to_owned);
        if sheet.error.is_some() {
            return None;
        }
        sheet.busy = true;
        Some((core, sheet.generation))
    }

    /// The end of the save of sheet `generation`, in every completion: in any session, and also
    /// after a panic, when `apply_folder_save` does not run (R59).
    fn folder_save_ended(&mut self, generation: u64) -> Vec<Followup> {
        self.entry_saves += 1;
        if let Some(sheet) = self
            .ui
            .folder_sheet
            .as_mut()
            .filter(|s| s.generation == generation)
        {
            sheet.busy = false;
        }
        Vec::new()
    }

    fn apply_folder_save(
        &mut self,
        generation: u64,
        result: std::result::Result<EntryId, FolderFailure>,
    ) -> Vec<Followup> {
        let open = self
            .ui
            .folder_sheet
            .as_ref()
            .is_some_and(|s| s.generation == generation);
        match result {
            Ok(_) if open => self.ui.folder_sheet = None,
            Ok(_) | Err(FolderFailure::Core(Error::Locked)) => {}
            Err(failure) => {
                let text = folder_error(&failure);
                match self.ui.folder_sheet.as_mut().filter(|_| open) {
                    Some(sheet) => sheet.error = Some(text),
                    // R58: the sheet went meanwhile; the reason still shows.
                    None => self.ui.toast = Some(text),
                }
            }
        }
        Vec::new()
    }

    /// The sheet as the window shows it.
    pub(super) fn folder_sheet_vm(&self) -> Option<FolderSheetVm> {
        let sheet = self.ui.folder_sheet.as_ref()?;
        let title = match sheet.folder {
            Some(_) => "Rename folder",
            None => "New folder",
        };
        Some(FolderSheetVm {
            title: title.into(),
            name: sheet.name.clone(),
            error: sheet.error.clone(),
            busy: sheet.busy,
        })
    }

    // ------------------------------------------------------------------------- delete

    /// "Delete folder…" of a folder row: the confirmation first (R12, R73). Its confirm
    /// (`confirm_modal`) runs `folder_delete`.
    pub fn delete_folder(&mut self, vault: VaultId, folder: EntryId) {
        let Some(found) = self.folder_of(vault, folder) else {
            return;
        };
        let text = format!(
            "Delete folder “{}”? Its items move to No folder.",
            folder_label(&found.name)
        );
        self.ui.modals.push_front(Modal::Confirm {
            text,
            action: ConfirmAction::DeleteFolder { vault, folder },
        });
    }

    /// The confirmed delete of `folder`: one tombstone, no item rewritten (ADR 0022). R84: a
    /// delete that core refuses says so.
    pub(super) fn folder_delete(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        vault: VaultId,
        folder: EntryId,
    ) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking(
            this,
            rt,
            move || delete_folder_record(&core, vault, folder),
            move |c, result| c.folder_deleted(vault, folder, result),
        );
    }

    fn folder_deleted(
        &mut self,
        vault: VaultId,
        folder: EntryId,
        result: std::result::Result<(), FolderFailure>,
    ) -> Vec<Followup> {
        match result {
            // Gone, also when another device deleted it first. R73: the selected folder row
            // goes, so its vault's "All items" shows (the vault list's reload does it too, later).
            Ok(()) | Err(FolderFailure::Deleted) => {
                if self.ui.selected_vault == Some(vault)
                    && self.ui.selected_folder == FolderFilter::Folder(folder)
                {
                    return self.show_all_items();
                }
            }
            // R84: the folder and the selection stay.
            Err(FolderFailure::Refused) => self.ui.toast = Some(DELETE_REFUSED.into()),
            Err(FolderFailure::Core(Error::Locked)) => {}
            Err(FolderFailure::Core(e)) => {
                self.ui.toast = Some(write_error(&e, "Could not delete the folder"));
            }
        }
        Vec::new()
    }

    // ------------------------------------------------------------------- drag and drop

    /// R71: what a drop of list row `entry` of `vault` on sidebar row `row` does: `Some(folder)`
    /// files it in `folder` (`None`: "No folder"); `None` refuses the drop. Only a folder row or
    /// the "No folder" row of the item's own vault takes it, and not the folder it is in now.
    /// The item must be in the list state (the drag comes from a list row).
    pub fn drop_folder(
        &self,
        vault: VaultId,
        entry: EntryId,
        row: RowKey,
    ) -> Option<Option<EntryId>> {
        let target = match row {
            RowKey::Folder(v, f) if v == vault && self.folder_of(v, f).is_some() => Some(f),
            RowKey::NoFolder(v)
                if v == vault && self.ui.vaults.iter().any(|x| x.summary.id == v) =>
            {
                None
            }
            _ => return None,
        };
        // R81: not while the item moves to another vault.
        if self.is_moving(vault, entry) {
            return None;
        }
        let summary = self.list_summary(vault, entry)?;
        (self.shown_folder(vault, summary.folder) != target).then_some(target)
    }

    /// R71: `entry` of `vault` goes into `folder` (`None`: "No folder"), one `get` and one
    /// `save` on the blocking pool. Only a folder that the sidebar shows for that vault; nothing
    /// when the list shows the item in that folder now, and no write when core has it there.
    pub fn set_entry_folder(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        vault: VaultId,
        entry: EntryId,
        folder: Option<EntryId>,
    ) {
        let core = {
            let c = Self::guard(this);
            if folder.is_some_and(|f| c.folder_of(vault, f).is_none()) || c.is_moving(vault, entry)
            {
                return;
            }
            let here = c
                .list_summary(vault, entry)
                .is_some_and(|s| c.shown_folder(vault, s.folder) == folder);
            if here {
                return;
            }
            c.node.core().clone()
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || file_in(&core, vault, entry, folder),
            |c| {
                c.entry_saves += 1;
                Vec::new()
            },
            |c, result| {
                match result {
                    // The `EntriesChanged` of the save reloads the counts, the list and the
                    // detail.
                    Ok(()) | Err(Error::Locked) => {}
                    Err(Error::NotFound) => c.ui.toast = Some(DELETED.into()),
                    Err(e) => c.ui.toast = Some(write_error(&e, "Could not move the item")),
                }
                Vec::new()
            },
        );
    }

    /// The folder of the sidebar that `folder` (an item's stored id) shows the item in: none
    /// for an id that is not a live folder of `vault` (ADR 0022).
    fn shown_folder(&self, vault: VaultId, folder: Option<EntryId>) -> Option<EntryId> {
        folder.filter(|f| self.folder_of(vault, *f).is_some())
    }

    /// `folder` of `vault` as the vault list holds it.
    fn folder_of(&self, vault: VaultId, folder: EntryId) -> Option<&FolderSummary> {
        self.ui
            .vaults
            .iter()
            .find(|v| v.summary.id == vault)?
            .folders
            .iter()
            .find(|f| f.id == folder)
    }

    /// The row of `entry` of `vault` in the list state (the list of the selection, the search).
    fn list_summary(&self, vault: VaultId, entry: EntryId) -> Option<&EntrySummary> {
        self.ui
            .rows
            .iter()
            .chain(&self.ui.results)
            .find(|s| s.vault == vault && s.id == entry)
    }

    // ------------------------------------------------------------------- move to vault

    /// R81: the move of `entry` of `vault` to another vault runs.
    pub(super) fn is_moving(&self, vault: VaultId, entry: EntryId) -> bool {
        self.ui
            .moving
            .is_some_and(|m| m.vault == vault && m.entry == entry)
    }

    /// R72: "Move to vault…" shows for an item of `vault` while another vault is open.
    pub(super) fn can_move(&self, vault: VaultId, kind: Kind) -> bool {
        kind != Kind::Folder && self.ui.vaults.iter().any(|v| v.summary.id != vault)
    }

    /// "Move to vault…" on the detail of `entry` of `vault`: the target picker (every other vault
    /// of this session). Nothing for an item that is not the one shown, or with no other vault.
    /// R86: one move at a time: nothing while a move runs.
    pub fn move_to_vault_prompt(&mut self, vault: VaultId, entry: EntryId) {
        let Some((v, e, kind, title)) = self.shown_item() else {
            return;
        };
        if (v, e) != (vault, entry) || !self.can_move(vault, kind) || self.ui.moving.is_some() {
            return;
        }
        let title = title.to_owned();
        self.ui.move_sheet = Some(MoveSheet {
            from: vault,
            entry,
            title,
        });
    }

    /// A target of the picker: the picker closes and the confirmation of the move shows (R12:
    /// only its confirm moves the item, `confirm_modal` → `item_move`). R86: nothing while a move
    /// runs.
    pub fn move_to_vault_confirm(&mut self, target: VaultId) {
        let Some(sheet) = self.ui.move_sheet.as_ref() else {
            return;
        };
        if target == sheet.from || self.ui.moving.is_some() {
            return;
        }
        let (Some(to), Some(from)) = (self.vault_name(target), self.vault_name(sheet.from)) else {
            return;
        };
        let text = move_text(&sheet.title, &to, &from);
        let action = ConfirmAction::MoveToVault {
            from: sheet.from,
            entry: sheet.entry,
            to: target,
        };
        self.ui.move_sheet = None;
        self.ui.modals.push_front(Modal::Confirm { text, action });
    }

    /// Cancel, or Escape, on the picker.
    pub fn cancel_move(&mut self) {
        self.ui.move_sheet = None;
    }

    /// The confirmed move: `entry().move_to_vault` on the blocking pool, with the action
    /// generation of now (R53) and a new move number (R86). Nothing while another move runs (one
    /// at a time, R86).
    pub(super) fn item_move(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        from: VaultId,
        entry: EntryId,
        to: VaultId,
    ) {
        let (core, generation, serial) = {
            let mut c = Self::guard(this);
            if c.ui.moving.is_some() {
                return;
            }
            c.move_serial += 1;
            let serial = c.move_serial;
            c.ui.moving = Some(PendingMove {
                vault: from,
                entry,
                serial,
            });
            (c.node.core().clone(), c.ui.action_generation, serial)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.entry().move_to_vault(from, entry, to),
            move |c| c.move_ended(serial),
            move |c, result| c.apply_move(generation, entry, to, result),
        );
    }

    /// R81: move `serial` ends, in every completion (also after a panic, R59 shape, and in a
    /// session that has ended). R86: only the pending move with that number ends: the completion
    /// of an older move, maybe of an earlier session, changes nothing. When the item's detail
    /// still shows (a stale or failed result, a panic), it is read again: a reload that found it
    /// gone kept it while the move ran.
    fn move_ended(&mut self, serial: u64) -> Vec<Followup> {
        let Some(ended) = self.ui.moving.filter(|m| m.serial == serial) else {
            return Vec::new();
        };
        self.ui.moving = None;
        let shown = self
            .ui
            .detail
            .as_ref()
            .is_some_and(|d| d.vault == ended.vault && d.entry == ended.entry);
        if shown {
            vec![Followup::LoadDetail]
        } else {
            Vec::new()
        }
    }

    /// The result of the move of `entry` to `to`, started with action generation `generation`.
    /// A success shows the target vault ("All items") and the new item; the detail of the old
    /// id closes. R53: only while the generation is current and the old item still the selected
    /// one; else the user went on, and the events reload the lists. An error shows as a toast
    /// in any case. Public so that a test can give it a late result.
    pub fn apply_move(
        &mut self,
        generation: u64,
        entry: EntryId,
        to: VaultId,
        result: Result<EntryId>,
    ) -> Vec<Followup> {
        match result {
            Ok(moved) => {
                if generation != self.ui.action_generation || self.ui.selected_entry != Some(entry)
                {
                    return Vec::new();
                }
                let mut followups = self.select(RowKey::Vault(to));
                self.show_entry(to, moved);
                followups.push(Followup::LoadDetail);
                followups
            }
            Err(Error::Locked) => Vec::new(),
            Err(e) => {
                self.ui.toast = Some(match e {
                    // The item, or the vault it goes to, is gone (deleted, or left, elsewhere).
                    Error::NotFound => DELETED.into(),
                    e => write_error(&e, "Could not move the item"),
                });
                Vec::new()
            }
        }
    }

    /// The vaults that an item of `from` can move to, in sidebar order.
    fn move_targets(&self, from: VaultId) -> Vec<MoveTarget> {
        self.ui
            .vaults
            .iter()
            .filter(|v| v.summary.id != from)
            .map(|v| MoveTarget {
                vault: v.summary.id,
                label: vault_label(&v.summary.name),
            })
            .collect()
    }

    /// The name of `vault` as the sidebar shows it, if the vault list holds it.
    pub(super) fn vault_name(&self, vault: VaultId) -> Option<String> {
        self.ui
            .vaults
            .iter()
            .find(|v| v.summary.id == vault)
            .map(|v| vault_label(&v.summary.name))
    }

    /// The picker as the window shows it.
    pub(super) fn move_sheet_vm(&self) -> Option<MoveSheetVm> {
        let sheet = self.ui.move_sheet.as_ref()?;
        Some(MoveSheetVm {
            text: format!("Move {} to:", item_name(&sheet.title)),
            targets: self.move_targets(sheet.from),
        })
    }

    // ------------------------------------------------------------- the Folder picker

    /// The Folder picker of the open form (R70): "No folder", then the folders of the form's
    /// vault as the vault list holds them (no core call), and the choice that shows: the form's
    /// folder, or "No folder" for an id that is not in the list. Empty with no form.
    pub fn form_folders(&self) -> (Vec<FolderChoice>, usize) {
        let Some(form) = self.ui.edit.as_ref() else {
            return (Vec::new(), 0);
        };
        let mut choices = vec![FolderChoice {
            folder: None,
            label: NO_FOLDER.into(),
        }];
        if let Some(view) = self.ui.vaults.iter().find(|v| v.summary.id == form.vault) {
            choices.extend(view.folders.iter().map(|f| FolderChoice {
                folder: Some(f.id),
                label: folder_label(&f.name),
            }));
        }
        let current = choices
            .iter()
            .position(|c| c.folder == form.folder)
            .unwrap_or(0);
        (choices, current)
    }

    /// A pick in the Folder picker: "No folder" or a folder of the form's vault (another id is
    /// refused). The save writes it (R70). A Secret form measures again (the folder counts in
    /// its size, R63).
    pub fn set_form_folder(&mut self, folder: Option<EntryId>) -> Vec<Followup> {
        let Some(form) = self.ui.edit.as_ref().filter(|f| !f.busy) else {
            return Vec::new();
        };
        if folder.is_some_and(|f| self.folder_of(form.vault, f).is_none()) {
            return Vec::new();
        }
        if let Some(form) = self.ui.edit.as_mut() {
            form.folder = folder;
            form.folder_picked = true;
        }
        self.secret_folder_changed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_of_one_to_512_bytes() {
        assert_eq!(NAME_LIMIT, 512, "the text names the limit");
        assert_eq!(name_error(""), Some(NAME_EMPTY));
        assert_eq!(
            name_error(" \t\u{3000}\n"),
            Some(NAME_EMPTY),
            "only whitespace"
        );
        assert_eq!(name_error(" a "), None);
        assert_eq!(name_error(&"é".repeat(256)), None);
        assert_eq!(name_error(&"x".repeat(513)), Some(NAME_LONG));
    }

    /// R85: no core reason in a folder text; a save's `NotFound` is not "deleted on another
    /// device" (only the read of a rename says that).
    #[test]
    fn folder_texts_name_no_core_reason() {
        let text = |f: FolderFailure| folder_error(&f);
        assert_eq!(text(FolderFailure::Deleted), FOLDER_DELETED);
        assert_eq!(
            text(FolderFailure::Core(Error::NotFound)),
            "Could not save the folder. Try again."
        );
        assert_eq!(
            text(FolderFailure::Core(Error::Schema("a core reason".into()))),
            NAME_LONG
        );
        assert_eq!(text(FolderFailure::Refused), DELETE_REFUSED);
    }

    #[test]
    fn texts_name_an_untitled_item_and_unnamed_folder() {
        assert_eq!(item_name(""), "this item");
        assert_eq!(folder_label(""), "Unnamed folder");
        assert!(move_text("", "B", "A").starts_with("Move this item to B? "));
    }
}
