//! Leave a vault, and Settings → Devices (Task 9; spec §6 Leave, §8).
//!
//! Leave (R93). "Leave vault…" of a vault row asks first (`ConfirmAction::LeaveVault`, R12): "Leave
//! *vault*? This Mac deletes its copy. Other devices keep the vault." Its confirm runs
//! `node.leave(vault)` on `dispatch` (up to 30 s: the node first ends the vault's sessions). While
//! it runs, the vault's "Invite a device…" and "Leave vault…" are disabled and refused. A success
//! takes the vault out of the window at once, and makes older vault-list reads and searches stale
//! (R100: fresh ones follow; core's `VaultsChanged` reloads too): the selection
//! goes to the first remaining vault's "All items" (or the no-vault window), and the detail, the
//! form, the folder and move sheets, the confirmations and the invite sheet of the vault close.
//! `Transport(Timeout)` (a session of the vault did not end; the call may already have cut its
//! sessions or burned its invite) says so in a toast; `NotFound` reloads the vault list; `Locked`
//! does nothing; any other error says it could not leave.
//!
//! Settings → Devices (R94, §8: read-only). The sheet has a list of sections (Task 9: "Devices";
//! Task 11 adds "General"). Per vault in sidebar order (`vault().list()`), its member devices
//! (`vault().members`), all in one call on the blocking pool when the sheet opens, and again on
//! each `VaultsChanged` (also sent on a member change and on `set_allow_relay`) while it is open
//! (`Followup::Devices`). A member shows its name, or the first 8 hex characters of its id when
//! it has none; this device has the label "This Mac". Names come from the other devices
//! (untrusted text, plain and eliding in the window). A new session empties the sheet (R50).

use std::sync::{Arc, Mutex};

use super::vaults::{device_label, vault_label};
use super::{AppController, ConfirmAction, Followup, Modal};
use crate::core_api::{
    Core, Error, FolderFilter, MemberInfo, Result, Transport, TransportError, VaultId,
};
use crate::runtime::RtHandle;

/// The secondary label of this device in a member list.
const THIS_MAC: &str = "This Mac";
const DEVICES: &str = "Devices";
const LOADING: &str = "Loading…";
const NO_VAULTS: &str = "No vault on this Mac yet.";
const DEVICES_FAILED: &str = "Could not load the devices.";

/// A section of the Settings sheet (Task 11 adds "General").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsSection {
    Devices,
}

/// One vault of Settings → Devices: its name as the sidebar shows it, and its members as core
/// lists them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VaultMembers {
    pub vault: VaultId,
    pub name: String,
    pub members: Vec<MemberInfo>,
}

/// The open Settings sheet (R94).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SettingsSheet {
    pub section: SettingsSection,
    /// The member lists of the last read; `None` until the first ends.
    pub devices: Option<Vec<VaultMembers>>,
    /// The last read failed.
    pub error: Option<&'static str>,
    /// The number of the newest read (`AppController::devices_token`).
    pub read: u64,
}

/// One row of Settings → Devices: a vault's heading, or a member (`detail`: "This Mac" for this
/// device).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceRowVm {
    pub text: String,
    pub detail: String,
    pub heading: bool,
}

/// The Settings sheet as the window shows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SettingsVm {
    pub sections: Vec<String>,
    /// The shown section, an index into `sections`.
    pub section: usize,
    pub rows: Vec<DeviceRowVm>,
    /// While loading, with no vault, or after a failed read; else empty.
    pub message: String,
}

/// The member lists of every vault this session can read, in sidebar order. A vault that goes
/// away during the read (left) is left out.
fn read_members(core: &Core) -> Result<Vec<VaultMembers>> {
    let mut out = Vec::new();
    for summary in core.vault().list()? {
        match core.vault().members(summary.id) {
            Ok(members) => out.push(VaultMembers {
                vault: summary.id,
                name: vault_label(&summary.name),
                members,
            }),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

impl<T: Transport> AppController<T> {
    // ------------------------------------------------------------------------- leave

    /// "Leave vault…" of a vault row: the confirmation first (R12, R93). Nothing while the
    /// vault's leave runs.
    pub fn leave_vault_prompt(&mut self, vault: VaultId) {
        if self.leaving.contains(&vault) {
            return;
        }
        let Some(label) = self.vault_name(vault) else {
            return;
        };
        self.push_prompt(Modal::Confirm {
            text: format!(
                "Leave {label}? This Mac deletes its copy. Other devices keep the vault."
            ),
            action: ConfirmAction::LeaveVault(vault),
        });
    }

    /// The confirmed leave of `vault` (`confirm_modal`): `node.leave` on `dispatch`. A second
    /// leave of the vault is refused while one runs; its end (in any session) frees the vault.
    pub fn leave_vault(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId) {
        let (leave, label) = {
            let mut c = Self::guard(this);
            if !c.leaving.insert(vault) {
                return;
            }
            let label = c.vault_name(vault).unwrap_or_else(|| vault_label(""));
            (c.node.leave(vault), label)
        };
        Self::dispatch_finally(
            this,
            rt,
            leave,
            move |c| {
                c.leaving.remove(&vault);
                Vec::new()
            },
            move |c, result| c.apply_leave(vault, &label, result),
        );
    }

    /// The result of the leave of `vault` (`label`: its name when the leave started). Public so
    /// that a test can give it an error that a real node cannot make on demand.
    pub fn apply_leave(
        &mut self,
        vault: VaultId,
        label: &str,
        result: Result<()>,
    ) -> Vec<Followup> {
        match result {
            Ok(()) => return self.vault_left(vault),
            Err(Error::Transport(TransportError::Timeout)) => {
                self.ui.toast = Some(format!(
                    "Could not leave {label} now. Try again in a moment."
                ));
            }
            Err(Error::NotFound) => return vec![Followup::ReloadVaults],
            Err(Error::Locked) => {}
            Err(e) => {
                eprintln!("p2pass-desktop: could not leave a vault: {e}");
                self.ui.toast = Some(format!("Could not leave {label}. Try again."));
            }
        }
        Vec::new()
    }

    /// `vault` is gone: out of the window now, with everything that shows it. R100: the
    /// vault-list reads and searches that started before are dropped when they end (they can
    /// still hold the vault); a fresh vault read, and a fresh search when a query is active,
    /// follow.
    fn vault_left(&mut self, vault: VaultId) -> Vec<Followup> {
        self.read_fence += 1;
        let mut followups = vec![Followup::ReloadVaults];
        if !self.ui.query.is_empty() {
            followups.push(Followup::Search);
        }
        followups.extend(self.window_without(vault));
        followups
    }

    /// The window without `vault`: its status, its rows, its detail, form, sheets and
    /// confirmations; the selection moves to the first remaining vault.
    fn window_without(&mut self, vault: VaultId) -> Vec<Followup> {
        // A left vault gets no final `SyncStatus` (1B carry-forward).
        self.slow_timers.end(vault);
        let ui = &mut self.ui;
        ui.sync.remove(&vault);
        ui.vaults.retain(|v| v.summary.id != vault);
        ui.results.retain(|r| r.vault != vault);
        let shown = ui.detail.as_ref().is_some_and(|d| d.vault == vault)
            || ui.edit.as_ref().is_some_and(|f| f.vault == vault);
        if shown {
            ui.deselect_entry();
        }
        if ui.folder_sheet.as_ref().is_some_and(|s| s.vault == vault) {
            ui.folder_sheet = None;
        }
        if ui.move_sheet.as_ref().is_some_and(|s| s.from == vault) {
            ui.move_sheet = None;
        }
        // The node burned the vault's invite.
        if ui.invite.as_ref().is_some_and(|s| s.vault == vault) {
            ui.invite = None;
        }
        ui.modals.retain(|m| match m {
            Modal::Confirm { action, .. } => !names_vault(action, vault),
            Modal::JoinConfirm { .. } => true,
        });
        if ui.selected_vault != Some(vault) {
            return Vec::new();
        }
        let first = ui.vaults.first().map(|v| v.summary.id);
        ui.selected_vault = first;
        ui.selected_folder = FolderFilter::All;
        ui.rows.clear();
        ui.deselect_entry();
        first.map(|_| Followup::LoadList).into_iter().collect()
    }

    /// The leave of `vault` runs (R93).
    pub fn is_leaving(&self, vault: VaultId) -> bool {
        self.leaving.contains(&vault)
    }

    // ------------------------------------------------------------- Settings → Devices

    /// The gear button of the sidebar: the Settings sheet on "Devices", and its read. Nothing
    /// while it is open.
    pub fn open_settings(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        {
            let mut c = Self::guard(this);
            if c.ui.settings.is_some() {
                return;
            }
            c.ui.settings = Some(SettingsSheet {
                section: SettingsSection::Devices,
                devices: None,
                error: None,
                read: 0,
            });
        }
        Self::load_devices(this, rt);
    }

    /// Done, or Escape.
    pub fn close_settings(&mut self) {
        self.ui.settings = None;
    }

    /// `Followup::Devices`: the member lists of every vault, in one call on the blocking pool,
    /// while the sheet is open. The newest read applies; an older one that ends later is dropped.
    pub(super) fn load_devices(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, token) = {
            let mut c = Self::guard(this);
            c.devices_token += 1;
            let token = c.devices_token;
            let Some(sheet) = c.ui.settings.as_mut() else {
                return;
            };
            sheet.read = token;
            (c.node.core().clone(), token)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || read_members(&core),
            move |c| c.devices_read_ended(token),
            move |c, result| {
                let Some(sheet) = c.ui.settings.as_mut().filter(|s| s.read == token) else {
                    return Vec::new();
                };
                match result {
                    Ok(devices) => {
                        sheet.devices = Some(devices);
                        sheet.error = None;
                    }
                    // R35 shape: a lock raced the read; its `Locked` event takes the sheet.
                    Err(Error::Locked) => sheet.error = None,
                    Err(e) => {
                        eprintln!("p2pass-desktop: could not read the devices: {e}");
                        sheet.error = Some(DEVICES_FAILED);
                    }
                }
                Vec::new()
            },
        );
    }

    /// The end of read `token` of Settings → Devices, in every completion (R59 shape): it runs
    /// before the result applies, and sets the failure text, which a result then replaces. So a
    /// read that ends with no result (a panic) says "Could not load the devices." instead of
    /// "Loading…" (R106). The end of an older read changes nothing. Public so that a test can
    /// end a read with no result: core has no panic to inject.
    pub fn devices_read_ended(&mut self, token: u64) -> Vec<Followup> {
        self.devices_reads += 1;
        if let Some(sheet) = self.ui.settings.as_mut().filter(|s| s.read == token) {
            sheet.error = Some(DEVICES_FAILED);
        }
        Vec::new()
    }

    /// The reads of Settings → Devices that have ended, in any session (tests settle on them).
    pub fn devices_reads(&self) -> u64 {
        self.devices_reads
    }

    /// The Settings sheet as the window shows it.
    pub fn settings_vm(&self) -> Option<SettingsVm> {
        let sheet = self.ui.settings.as_ref()?;
        let mut rows = Vec::new();
        for group in sheet.devices.iter().flatten() {
            rows.push(DeviceRowVm {
                text: group.name.clone(),
                detail: String::new(),
                heading: true,
            });
            rows.extend(group.members.iter().map(|m| DeviceRowVm {
                text: device_label(m),
                detail: if m.is_self { THIS_MAC } else { "" }.into(),
                heading: false,
            }));
        }
        let message = match (&sheet.error, &sheet.devices) {
            (Some(text), _) => text,
            (None, None) => LOADING,
            (None, Some(devices)) if devices.is_empty() => NO_VAULTS,
            (None, Some(_)) => "",
        };
        let section = match sheet.section {
            SettingsSection::Devices => 0,
        };
        Some(SettingsVm {
            sections: vec![DEVICES.into()],
            section,
            rows,
            message: message.into(),
        })
    }
}

/// The confirmation `action` is about an item, a folder or the leave of `vault`.
fn names_vault(action: &ConfirmAction, vault: VaultId) -> bool {
    match *action {
        ConfirmAction::DeleteEntry { vault: v, .. }
        | ConfirmAction::DeleteFolder { vault: v, .. }
        | ConfirmAction::LeaveVault(v) => v == vault,
        ConfirmAction::MoveToVault { from, to, .. } => from == vault || to == vault,
    }
}
