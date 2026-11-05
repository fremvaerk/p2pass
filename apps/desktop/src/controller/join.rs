//! The join sheet (Task 9; spec §6, §8: "join (… paste string)"), the joiner's side of a join.
//!
//! R89. The code typed or pasted into its field is in the controller
//! (`Zeroizing`). "Join" runs one task on `dispatch`: `accept` (it decodes the code: outer white
//! space and case do not matter), then the code of the session goes to the UI thread (the line
//! "Code: 123 456 — check that the other Mac shows the same code" and "Waiting for the other
//! Mac…"), then `finish`. Each core result maps to one text ([`join_text`]); a success names the
//! vault as the sidebar does (`vault().list()`). Cancel aborts the task (the `JoinSession` drops,
//! and with it the stream). A new session takes the sheet and stops its join; a result of an
//! older session or an older join is dropped.
//!
//! The code is in no `Debug`, log, toast or error text; no text here carries a core error's
//! `Display` (R85). The joined vault's name comes from another device: the window shows it apart
//! from the fixed word, in a plain eliding text (R102). Task 10 adds the camera scan here.

use std::sync::{Arc, Mutex, Weak};

use zeroize::Zeroizing;

use super::vaults::vault_label;
use super::{AppController, Epoch, Followup};
use crate::core_api::{Error, Result, Sas, Transport, TransportError, VaultId, VaultSummary};
use crate::runtime::RtHandle;

const NOT_INVITE: &str = "This is not a p2pass invite code.";
const REJECTED: &str = "Join was rejected";
const RELAY_ONLY: &str =
    "The other Mac is reachable only via relay — joining needs a direct connection";
const UNREACHABLE: &str = "Could not reach the other Mac. Keep its invite open and try again.";
const LOST: &str = "The connection to the other Mac was lost. Create a new invite and try again.";
const JOIN_FAILED: &str = "Join failed. Try again with a new invite.";
const WAITING: &str = "Waiting for the other Mac…";

/// The open join sheet (R89). No `Debug`: the typed code is a secret.
pub struct JoinSheet {
    /// The text of the "Invite code" field (wiped on drop).
    pub code: Zeroizing<String>,
    pub stage: JoinStage,
    /// The number of the sheet's current join (`AppController::join_serial`): a result of
    /// another join is dropped.
    pub serial: u64,
    /// Aborts the join task (Cancel, a new session).
    abort: Option<tokio::task::AbortHandle>,
}

impl JoinSheet {
    /// The sheet goes: its join stops.
    pub(super) fn stop(self) {
        if let Some(abort) = self.abort {
            abort.abort();
        }
    }
}

/// Where a join is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum JoinStage {
    /// The field can be edited; the text of the last join that failed, if any.
    Edit { error: Option<&'static str> },
    /// `accept` runs: it connects to the inviter.
    Connecting,
    /// `finish` runs: the inviter's dialog shows the same code.
    Waiting(Sas),
    /// Joined: the vault's name as the sidebar shows it ("Joined *vault*", R102: the name apart).
    Joined(String),
}

/// The join sheet as the window shows it ([`AppController::join_vm`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct JoinVm {
    /// "Code: 123 456 — check that the other Mac shows the same code" while waiting; else empty.
    pub code_line: String,
    /// "Waiting for the other Mac…", or the text of a failed join.
    pub status: String,
    /// `status` is a failure.
    pub error: bool,
    /// A join runs: the field and "Join" are disabled (Cancel is not: it aborts the join).
    pub busy: bool,
    /// "Join" is enabled: the field holds more than white space, and no join runs.
    pub can_join: bool,
    /// The join succeeded: "Done" closes the sheet.
    pub done: bool,
    /// R102: with `done`, the joined vault's name as the sidebar shows it (untrusted: it elides
    /// after the fixed word "Joined").
    pub joined: String,
}

/// How a join ended, on the runtime: `accept` failed, or `finish` returned.
#[derive(Debug)]
pub enum JoinEnd {
    Accept(Error),
    Finish(Result<VaultId>),
}

/// R89: the text of a join that ended; `None` for a success (the vault's name follows) and for
/// `Locked` (the lock takes the sheet).
pub fn join_text(end: &JoinEnd) -> Option<&'static str> {
    Some(match end {
        JoinEnd::Accept(Error::Locked) | JoinEnd::Finish(Err(Error::Locked) | Ok(_)) => {
            return None;
        }
        JoinEnd::Accept(Error::Schema(_)) => NOT_INVITE,
        JoinEnd::Accept(Error::JoinRejected) | JoinEnd::Finish(Err(Error::JoinRejected)) => {
            REJECTED
        }
        JoinEnd::Accept(Error::Transport(TransportError::RelayOnly))
        | JoinEnd::Finish(Err(Error::Transport(TransportError::RelayOnly))) => RELAY_ONLY,
        JoinEnd::Accept(Error::Transport(_)) => UNREACHABLE,
        JoinEnd::Finish(Err(Error::Transport(_))) => LOST,
        JoinEnd::Accept(_) | JoinEnd::Finish(Err(_)) => JOIN_FAILED,
    })
}

impl<T: Transport> AppController<T> {
    /// "Join a vault…": the join sheet with an empty field. Nothing while it is open.
    pub fn open_join(&mut self) {
        if self.ui.join.is_some() {
            return;
        }
        self.join_serial += 1;
        self.ui.join = Some(JoinSheet {
            code: Zeroizing::new(String::new()),
            stage: JoinStage::Edit { error: None },
            serial: self.join_serial,
            abort: None,
        });
    }

    /// An edit of the "Invite code" field: its text, while no join runs. The text of the last
    /// failure goes.
    pub fn set_join_code(&mut self, code: Zeroizing<String>) {
        if let Some(sheet) = self
            .ui
            .join
            .as_mut()
            .filter(|s| matches!(s.stage, JoinStage::Edit { .. }))
        {
            sheet.code = code;
            sheet.stage = JoinStage::Edit { error: None };
        }
    }

    /// "Join" with the field's text `code`: one task on `dispatch` (R89), `accept`, the code of
    /// the session to the sheet, then `finish`. Nothing without the sheet, while a join runs, or
    /// for a field of white space only.
    pub fn join_with_code(this: &Arc<Mutex<Self>>, rt: &RtHandle, code: Zeroizing<String>) {
        let (node, accepted, serial, epoch) = {
            let mut c = Self::guard(this);
            let epoch = c.epoch;
            c.join_serial += 1;
            let serial = c.join_serial;
            let node = c.node.clone();
            let Some(sheet) =
                c.ui.join
                    .as_mut()
                    .filter(|s| matches!(s.stage, JoinStage::Edit { .. }))
            else {
                return;
            };
            sheet.code = code;
            if sheet.code.trim().is_empty() {
                return;
            }
            sheet.serial = serial;
            sheet.stage = JoinStage::Connecting;
            (node, sheet.code.clone(), serial, epoch)
        };
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        let join = async move {
            // `accept` decodes the code here, on the runtime.
            let session = match node.invite().accept(&accepted).await {
                Ok(session) => session,
                Err(e) => return JoinEnd::Accept(e),
            };
            drop(accepted);
            let sas = session.sas();
            post.post(move || Self::join_code_shown(&ctl, epoch, serial, sas));
            JoinEnd::Finish(session.finish().await)
        };
        let abort = Self::dispatch_finally(
            this,
            rt,
            join,
            move |c| c.join_ended(serial),
            move |c, end| c.apply_join(serial, end),
        );
        if let Some(sheet) = Self::guard(this)
            .ui
            .join
            .as_mut()
            .filter(|s| s.serial == serial)
        {
            sheet.abort = Some(abort);
        }
    }

    /// The code of join `serial`'s session, posted by its task between `accept` and `finish`:
    /// the sheet shows it, if the session and the join are still the ones it started in.
    fn join_code_shown(ctl: &Weak<Mutex<Self>>, epoch: Epoch, serial: u64, sas: Sas) {
        let Some(ctl) = ctl.upgrade() else {
            return;
        };
        let hook = {
            let mut c = Self::guard(&ctl);
            if c.epoch != epoch {
                return;
            }
            match c.ui.join.as_mut() {
                Some(sheet) if sheet.serial == serial && sheet.stage == JoinStage::Connecting => {
                    sheet.stage = JoinStage::Waiting(sas);
                }
                _ => return,
            }
            c.on_change.clone()
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The end of join `serial`, in every completion (R59 shape): a join that still shows as
    /// running gives its field back. `apply_join` then sets the result (it runs after this),
    /// unless a panic came instead (its toast says so).
    fn join_ended(&mut self, serial: u64) -> Vec<Followup> {
        if let Some(sheet) = self.ui.join.as_mut().filter(|s| {
            s.serial == serial && matches!(s.stage, JoinStage::Connecting | JoinStage::Waiting(_))
        }) {
            sheet.abort = None;
            sheet.stage = JoinStage::Edit { error: None };
        }
        Vec::new()
    }

    /// The result of join `serial` (R89): its text in the sheet (a failure gives the field back);
    /// a success reads the vault's name (`Followup::JoinedName`), and the sidebar selects the
    /// vault once it lists it. `Locked` changes nothing: its event takes the sheet. A result of
    /// another join is dropped. Public so that a test can give it every result.
    pub fn apply_join(&mut self, serial: u64, end: JoinEnd) -> Vec<Followup> {
        let Some(sheet) = self.ui.join.as_mut().filter(|s| s.serial == serial) else {
            return Vec::new();
        };
        sheet.abort = None;
        if let JoinEnd::Finish(Ok(vault)) = end {
            // Done; the name follows.
            sheet.stage = JoinStage::Joined(String::new());
            self.new_vault = Some(vault);
            let mut followups = vec![Followup::JoinedName { serial, vault }];
            if self.ui.vaults.iter().any(|v| v.summary.id == vault) {
                followups.extend(self.select_new_vault());
            }
            return followups;
        }
        if let Some(text) = join_text(&end) {
            sheet.stage = JoinStage::Edit { error: Some(text) };
        }
        Vec::new()
    }

    /// `Followup::JoinedName`: `vault().list()` on the blocking pool for the joined vault's name.
    pub(super) fn load_joined_name(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        serial: u64,
        vault: VaultId,
    ) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking(
            this,
            rt,
            move || core.vault().list(),
            move |c, result| c.apply_joined_name(serial, vault, result),
        );
    }

    /// "Joined *vault*" (the name as the sidebar shows it) in the sheet of join `serial`.
    /// Public so that a test can give it a list.
    pub fn apply_joined_name(
        &mut self,
        serial: u64,
        vault: VaultId,
        result: Result<Vec<VaultSummary>>,
    ) -> Vec<Followup> {
        let Some(sheet) = self.ui.join.as_mut().filter(|s| s.serial == serial) else {
            return Vec::new();
        };
        let name = match result {
            Ok(list) => list
                .into_iter()
                .find(|v| v.id == vault)
                .map(|v| v.name)
                .unwrap_or_default(),
            Err(Error::Locked) => return Vec::new(),
            Err(e) => {
                eprintln!("p2pass-desktop: could not read the joined vault's name: {e}");
                String::new()
            }
        };
        sheet.stage = JoinStage::Joined(vault_label(&name));
        Vec::new()
    }

    /// Cancel, Escape or Done: the sheet closes with no text; a join that runs is aborted (its
    /// `JoinSession` drops, and the inviter's dialog closes).
    pub fn cancel_join(&mut self) {
        if let Some(sheet) = self.ui.join.take() {
            sheet.stop();
        }
    }

    /// The join sheet as the window shows it.
    pub fn join_vm(&self) -> Option<JoinVm> {
        let sheet = self.ui.join.as_ref()?;
        let mut vm = JoinVm {
            code_line: String::new(),
            status: String::new(),
            error: false,
            busy: false,
            can_join: false,
            done: false,
            joined: String::new(),
        };
        match &sheet.stage {
            JoinStage::Edit { error } => {
                vm.status = error.unwrap_or_default().to_owned();
                vm.error = error.is_some();
                vm.can_join = !sheet.code.trim().is_empty();
            }
            JoinStage::Connecting => vm.busy = true,
            JoinStage::Waiting(sas) => {
                vm.code_line =
                    format!("Code: {sas} — check that the other Mac shows the same code");
                vm.status = WAITING.to_owned();
                vm.busy = true;
            }
            JoinStage::Joined(vault) => {
                vm.joined = vault.clone();
                vm.done = true;
            }
        }
        Some(vm)
    }
}
