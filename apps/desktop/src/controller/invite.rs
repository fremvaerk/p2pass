//! Invites (Task 9; spec §6, §8): the invite sheet of the inviter, the join-confirm dialog and
//! the "may not have received the key" message. The join sheet of the joiner is in `join.rs`.
//!
//! The invite sheet (R88). `open_invite` shows it at once ("Preparing the invite…"), waits for
//! the relay check (`OnlineCheck` with 2 s on `dispatch`, its result ignored: right after start
//! the transport's address hints have no relay URL yet, 1C carry-forward), then makes the invite
//! (`invite().create` on `dispatch_blocking`, `Followup::CreateInvite`). The sheet then holds the
//! code (`Zeroizing`), the bridge draws its QR code once per sheet (`qr.rs`), and a 1 s timer
//! counts down to `expires_at` (the inviter's wall clock, advisory: the node's own 10-minute
//! timer decides). At 0:00 the code goes and the invite is cancelled. Close and Escape cancel it
//! (`invite().cancel` on `dispatch_blocking`). The invite is single use: when the user answers
//! its join request, or core closes that request, the sheet closes too. A ticket that comes for
//! a sheet that is no longer open is cancelled at once. One sheet at a time; a new session takes
//! it (a lock burns every invite in core). R99: a request belongs to the sheet that was open for
//! a vault of its name when it came; only that sheet closes with it.
//!
//! The join-confirm dialog (R90): the front `Modal::JoinConfirm`, in front of any form or sheet
//! (Task 3 order rule). Allow and Decline answer the request that the dialog shows
//! (`invite().confirm` on `dispatch_blocking`), and the dialog leaves at once. Each new request
//! asks for attention (R91: `Followup::Attention`; the bridge brings the app forward). The quit
//! sequence drops the requests first (R92: no answer; core's shutdown rejects the join).
//!
//! The no-ack message (R95, §6 step 6): its own queue (`UiState::notices`), which a new session
//! keeps; it shows on the main window only, behind the modals.
//!
//! Names from another device (the device name; and the vault name of a request, which the
//! inviter's own vault has) are untrusted text: the view models give them apart from the fixed
//! words, and the window shows each in a plain eliding `Text`. No text here carries a core
//! error's `Display` (R85); the code is in no `Debug`, log, toast or error text.

use std::mem;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zeroize::{Zeroize, Zeroizing};

use super::vaults::vault_label;
use super::{AppController, Followup, Modal};
use crate::core_api::{
    Error, InviteTicket, JoinRequestId, Node, Result, Sas, Transport, TransportError, VaultId,
};
use crate::runtime::RtHandle;

/// R88: the relay wait before an invite is made.
const ONLINE_WAIT: Duration = Duration::from_secs(2);

const PREPARING: &str = "Preparing the invite…";
const NOT_SHAREABLE: &str = "This vault cannot be shared from this Mac.";
const CREATE_FAILED: &str = "Could not create an invite. Try again.";
const EXPIRED: &str = "This invite expired. Close this window and create a new invite.";

/// The open invite sheet (R88). No `Debug`: the code is a secret.
pub struct InviteSheet {
    pub vault: VaultId,
    /// The number of this sheet (`AppController::invite_serial`): unique for the app's run.
    pub serial: u64,
    pub state: InviteState,
}

/// What the invite sheet holds. No `Debug`: the code is a secret.
pub enum InviteState {
    /// The relay wait and `create` run.
    Preparing,
    /// The invite: its code (`P2PASS1:…`, wiped on drop) and `expires_at` (wall time in ms).
    Ready {
        code: Zeroizing<String>,
        expires_at: u64,
    },
    /// The countdown reached 0:00: the code is gone and the invite cancelled.
    Expired,
    /// `create` failed; the text says why.
    Failed(&'static str),
}

/// The invite sheet as the window shows it ([`AppController::invite_vm`]). No `Debug`: `code`.
pub struct InviteVm<'a> {
    /// The sheet's number: the bridge draws the QR code once per number.
    pub serial: u64,
    /// The vault's name as the sidebar shows it (untrusted text: it elides).
    pub vault: String,
    /// The code, while the invite is valid by the clock.
    pub code: Option<&'a str>,
    /// "Expires in 9:41" with the code; empty without.
    pub countdown: String,
    /// "Preparing the invite…", a failure, or the expiry; empty with the code.
    pub message: String,
    /// The controller still holds the code: the 1 s timer runs, also once the clock has passed
    /// `expires_at`, until its tick drops the code and cancels the invite.
    pub counting: bool,
}

/// The join-confirm dialog (R90): the request it answers, the names (untrusted, each its own
/// eliding text), the code ("123 456", bold), and the dialog's accessible label: the code, then
/// the whole sentence of §6 (R105).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct JoinConfirmVm {
    pub request: JoinRequestId,
    pub device: String,
    pub vault: String,
    pub code: String,
    pub label: String,
    /// R98: Allow is enabled (`Timing::allow_delay` has passed since the request showed).
    pub allow_ready: bool,
    /// The join goes through a relay: `RELAY_LINE`; else empty.
    pub relay_line: String,
}

/// The line of a relayed join in the join-confirm dialog (design §4.8 step 3).
const RELAY_LINE: &str = "This join goes through a relay (end-to-end encrypted). Allow also turns on relayed sync for this vault on this Mac.";

/// R95: one "may not have received the key" message (`CoreEvent::JoinAdmittedNoAck`). The names
/// come from core: the device's from that device (untrusted).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NoAckNotice {
    pub device_name: String,
    pub vault_name: String,
}

/// The front no-ack message as the window shows it: the names apart, and the whole sentence of
/// §6 step 6 as the accessible label.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NoticeVm {
    pub device: String,
    pub vault: String,
    pub label: String,
}

/// The ticket of one `create`, from the blocking pool to the `finish` of its dispatch, which
/// runs in every completion (a stale one too): there `invite_created` decides whether a sheet
/// takes it or it is cancelled.
/// R106 (m9): a ticket that no `finish` took (the runtime shut down first: `Outcome::Cancelled`)
/// has its code wiped when the slot drops (core's `InviteTicket` does not wipe itself).
#[derive(Default)]
struct TicketSlot(Mutex<Option<Result<InviteTicket>>>);

impl TicketSlot {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Result<InviteTicket>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, ticket: Result<InviteTicket>) {
        *self.slot() = Some(ticket);
    }

    fn take(&self) -> Option<Result<InviteTicket>> {
        self.slot().take()
    }

    /// Wipes the code of a ticket that is still here.
    fn wipe(&self) {
        if let Some(Ok(ticket)) = self.slot().as_mut() {
            ticket.code.zeroize();
        }
    }
}

impl Drop for TicketSlot {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// "Expires in 9:41": the whole seconds left, rounded up (10:00 right after `create`).
fn countdown(ms_left: u64) -> String {
    let seconds = ms_left.div_ceil(1000);
    format!("Expires in {}:{:02}", seconds / 60, seconds % 60)
}

/// The accessible text of the join-confirm dialog: the code first (R105: a device name can hold
/// a false code; VoiceOver reads the real one before it), then the sentence of §6 step 3, which
/// the dialog shows verbatim.
fn confirm_label(device: &str, vault: &str, sas: Sas) -> String {
    format!(
        "Join request. Code: {sas}. {device} wants to join {vault}. Code: {sas} — does the \
         joining device show the same code? Allow?"
    )
}

/// The no-ack sentence (§6 step 6).
fn no_ack_label(device: &str, vault: &str) -> String {
    format!(
        "{device} was added to {vault} but may not have received the key. If it doesn't appear \
         in sync, create a new invite."
    )
}

/// `invite().cancel` of each code, on the blocking pool. Only the code counts there
/// (`InviteApi::cancel` decodes it); the ticket's copy is wiped after the call.
fn cancel_all<T: Transport>(node: &Node<T>, codes: Vec<(Zeroizing<String>, u64)>) {
    for (mut code, expires_at) in codes {
        let mut ticket = InviteTicket {
            code: mem::take(&mut *code),
            expires_at,
        };
        node.invite().cancel(&ticket);
        ticket.code.zeroize();
    }
}

impl<T: Transport> AppController<T> {
    // ------------------------------------------------------------------- the invite sheet

    /// "Invite a device…" of a vault row: the sheet at once, then the relay wait (2 s at most),
    /// then `create` (`Followup::CreateInvite`). Nothing while a sheet is open (one at a time) or
    /// while the vault leaves (R93).
    pub fn open_invite(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId) {
        let (check, serial) = {
            let mut c = Self::guard(this);
            if c.ui.invite.is_some() || c.leaving.contains(&vault) {
                return;
            }
            c.invite_serial += 1;
            let serial = c.invite_serial;
            c.ui.invite = Some(InviteSheet {
                vault,
                serial,
                state: InviteState::Preparing,
            });
            ((c.online)(ONLINE_WAIT), serial)
        };
        // The result of the check does not matter: a LAN without internet always times out.
        Self::dispatch(this, rt, check, move |_, _online| {
            vec![Followup::CreateInvite { serial }]
        });
    }

    /// `invite().create` for sheet `serial`, if it still waits for one. The ticket goes through a
    /// slot to the `finish` of the call, which runs in every completion: so a ticket of a sheet
    /// that closed meanwhile, also by a new session, is cancelled ([`Self::invite_created`]).
    pub(super) fn create_invite(this: &Arc<Mutex<Self>>, rt: &RtHandle, serial: u64) {
        let (node, vault) = {
            let c = Self::guard(this);
            let Some(sheet) =
                c.ui.invite
                    .as_ref()
                    .filter(|s| s.serial == serial && matches!(s.state, InviteState::Preparing))
            else {
                return;
            };
            (c.node.clone(), sheet.vault)
        };
        let slot = Arc::new(TicketSlot::default());
        let put = Arc::clone(&slot);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || put.put(node.invite().create(vault)),
            move |c| {
                let ticket = slot.take();
                match ticket {
                    Some(result) => c.invite_created(serial, result),
                    // `create` panicked (the completion's toast says so).
                    None => {
                        c.invite_failed(serial, CREATE_FAILED);
                        Vec::new()
                    }
                }
            },
            |_, ()| Vec::new(),
        );
    }

    /// The result of `create` for sheet `serial`, in any session. The sheet takes a ticket only
    /// while it is open and waits for one; any other ticket is cancelled at once
    /// (`Followup::CancelInvites`). Errors: `Locked` closes the sheet (core burns the invites of
    /// a lock), `NotFound` and the others say so in it, `Transport(Closed)` (the node shut down:
    /// the app quits) changes nothing. Public so that a test can give it a ticket late.
    pub fn invite_created(&mut self, serial: u64, result: Result<InviteTicket>) -> Vec<Followup> {
        let waiting = self
            .ui
            .invite
            .as_ref()
            .is_some_and(|s| s.serial == serial && matches!(s.state, InviteState::Preparing));
        match result {
            Ok(mut ticket) => {
                let code = Zeroizing::new(mem::take(&mut ticket.code));
                if !waiting {
                    self.late_invites.push((code, ticket.expires_at));
                    return vec![Followup::CancelInvites];
                }
                if let Some(sheet) = self.ui.invite.as_mut() {
                    sheet.state = InviteState::Ready {
                        code,
                        expires_at: ticket.expires_at,
                    };
                }
            }
            Err(_) if !waiting => {}
            Err(Error::Locked) => self.ui.invite = None,
            Err(Error::Transport(TransportError::Closed)) => {}
            Err(Error::NotFound) => self.invite_failed(serial, NOT_SHAREABLE),
            Err(e) => {
                eprintln!("p2pass-desktop: could not create an invite: {e}");
                self.invite_failed(serial, CREATE_FAILED);
            }
        }
        Vec::new()
    }

    /// Sheet `serial`, while it waits for its invite, says why it has none.
    fn invite_failed(&mut self, serial: u64, text: &'static str) {
        if let Some(sheet) = self
            .ui
            .invite
            .as_mut()
            .filter(|s| s.serial == serial && matches!(s.state, InviteState::Preparing))
        {
            sheet.state = InviteState::Failed(text);
        }
    }

    /// Close, or Escape: the sheet closes and its invite is cancelled. A `create` that still runs
    /// is cancelled when its ticket comes.
    pub fn close_invite(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let code = Self::guard(this).take_invite();
        if let Some(code) = code {
            Self::cancel_invites(this, rt, vec![code]);
        }
    }

    /// The invite sheet goes; the code it held, to cancel.
    pub(super) fn take_invite(&mut self) -> Option<(Zeroizing<String>, u64)> {
        match self.ui.invite.take()?.state {
            InviteState::Ready { code, expires_at } => Some((code, expires_at)),
            _ => None,
        }
    }

    /// `Followup::CancelInvites`: the late invites (`late_invites`) are cancelled.
    pub(super) fn cancel_late_invites(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let codes = mem::take(&mut Self::guard(this).late_invites);
        if !codes.is_empty() {
            Self::cancel_invites(this, rt, codes);
        }
    }

    /// `invite().cancel` of `codes` on the blocking pool (R88), in any session (only its count
    /// is applied).
    fn cancel_invites(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        codes: Vec<(Zeroizing<String>, u64)>,
    ) {
        let node = Self::guard(this).node.clone();
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || cancel_all(&node, codes),
            |c| {
                c.invite_cancels += 1;
                Vec::new()
            },
            |_, ()| Vec::new(),
        );
    }

    /// The 1 s timer of the countdown, at `now_ms` (unix ms): at 0:00 the code goes from the
    /// sheet and the invite is cancelled.
    pub fn invite_tick(this: &Arc<Mutex<Self>>, rt: &RtHandle, now_ms: u64) {
        let code = {
            let mut c = Self::guard(this);
            let Some(sheet) = c.ui.invite.as_mut() else {
                return;
            };
            match &sheet.state {
                InviteState::Ready { expires_at, .. } if *expires_at <= now_ms => {
                    match mem::replace(&mut sheet.state, InviteState::Expired) {
                        InviteState::Ready { code, expires_at } => Some((code, expires_at)),
                        _ => None,
                    }
                }
                _ => None,
            }
        };
        if let Some(code) = code {
            Self::cancel_invites(this, rt, vec![code]);
        }
    }

    /// The invite sheet at `now_ms` (unix ms): the code only while the clock says it is valid
    /// (a tick that has not run yet does not keep it on screen).
    pub fn invite_vm(&self, now_ms: u64) -> Option<InviteVm<'_>> {
        let sheet = self.ui.invite.as_ref()?;
        let vault = self
            .vault_name(sheet.vault)
            .unwrap_or_else(|| vault_label(""));
        let (code, countdown, message) = match &sheet.state {
            InviteState::Ready { code, expires_at } if *expires_at > now_ms => (
                Some(code.as_str()),
                countdown(expires_at - now_ms),
                String::new(),
            ),
            InviteState::Ready { .. } | InviteState::Expired => {
                (None, String::new(), EXPIRED.to_owned())
            }
            InviteState::Preparing => (None, String::new(), PREPARING.to_owned()),
            InviteState::Failed(text) => (None, String::new(), (*text).to_owned()),
        };
        Some(InviteVm {
            serial: sheet.serial,
            vault,
            code,
            countdown,
            message,
            counting: matches!(sheet.state, InviteState::Ready { .. }),
        })
    }

    /// "Copy" of the invite sheet (and ⌘C on its code): the code goes through the copy path of
    /// the items (R52: concealed; the 90 s clear, the clear on lock and quit; R55).
    pub fn copy_invite(&mut self) -> Vec<Followup> {
        let code = match self.ui.invite.as_ref().map(|s| &s.state) {
            Some(InviteState::Ready { code, .. }) => Zeroizing::new(code.as_str().to_owned()),
            _ => return Vec::new(),
        };
        self.write_clipboard(&code)
    }

    /// The cancels of invites that have ended (tests settle on them).
    pub fn invite_cancels(&self) -> u64 {
        self.invite_cancels
    }

    // ------------------------------------------------------------ the join-confirm dialog

    /// The front dialog, when it is a join request (R90).
    pub fn join_confirm_vm(&self) -> Option<JoinConfirmVm> {
        let Some(Modal::JoinConfirm {
            request,
            device_name,
            vault_name,
            sas,
            relayed,
            ..
        }) = self.ui.modals.front()
        else {
            return None;
        };
        Some(JoinConfirmVm {
            request: *request,
            device: device_name.clone(),
            vault: vault_name.clone(),
            code: sas.to_string(),
            label: {
                let label = confirm_label(device_name, vault_name, *sas);
                if *relayed {
                    format!("{label} {RELAY_LINE}")
                } else {
                    label
                }
            },
            relay_line: if *relayed { RELAY_LINE } else { "" }.to_owned(),
            allow_ready: self.front_request.is_some_and(|(r, since)| {
                r == *request && Instant::now() >= since + self.timing.allow_delay
            }),
        })
    }

    /// "Allow" on the dialog of `request` (R98: refused within `Timing::allow_delay` of the
    /// request becoming the front one).
    pub fn allow_join(this: &Arc<Mutex<Self>>, rt: &RtHandle, request: JoinRequestId) {
        Self::answer_join(this, rt, request, Some(Instant::now()));
    }

    /// `allow_join` at `now` (the clock seam of the tests). Only in test builds (the
    /// `test-seams` feature, R183): any `now` can skip the R98 delay.
    #[cfg(feature = "test-seams")]
    pub fn allow_join_at(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        request: JoinRequestId,
        now: Instant,
    ) {
        Self::answer_join(this, rt, request, Some(now));
    }

    /// "Decline", or Escape, on the dialog of `request`: the invite is burned. At once (R98).
    pub fn decline_join(this: &Arc<Mutex<Self>>, rt: &RtHandle, request: JoinRequestId) {
        Self::answer_join(this, rt, request, None);
    }

    /// R98: when the front join request became the front one (the time its dialog showed).
    pub fn join_front_since(&self) -> Option<Instant> {
        self.front_request.map(|(_, since)| since)
    }

    /// The answer to `request` (`invite().confirm` on the blocking pool): an Allow at `Some(now)`,
    /// a Decline at `None`. R98: only for the request that shows (the front one; a queued id
    /// changes nothing), and an Allow only once `Timing::allow_delay` has passed since it showed.
    /// The dialog leaves at once (a `JoinConfirmClosed` that core sends after an Allow that
    /// admitted nothing finds no dialog), and so does the invite sheet (R88: the invite was
    /// claimed, it is single use).
    fn answer_join(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        request: JoinRequestId,
        allow_at: Option<Instant>,
    ) {
        let (node, invite) = {
            let mut c = Self::guard(this);
            let shown = c.front_request.filter(|(r, _)| *r == request);
            let Some((_, since)) = shown else {
                return;
            };
            if allow_at.is_some_and(|now| now < since + c.timing.allow_delay) {
                return;
            }
            let Some(sheet) = c.remove_request(request) else {
                return;
            };
            (c.node.clone(), c.take_invite_of(sheet))
        };
        let allow = allow_at.is_some();
        Self::dispatch_blocking(
            this,
            rt,
            move || node.invite().confirm(request, allow),
            |_, ()| Vec::new(),
        );
        if let Some(code) = invite {
            Self::cancel_invites(this, rt, vec![code]);
        }
    }

    /// The dialog of `request` leaves. `None` when it was not there; else the invite sheet it
    /// belongs to (R99), if any.
    fn remove_request(&mut self, request: JoinRequestId) -> Option<Option<u64>> {
        let at =
            self.ui.modals.iter().position(
                |m| matches!(m, Modal::JoinConfirm { request: r, .. } if *r == request),
            )?;
        let removed = self.ui.modals.remove(at);
        self.note_front(Instant::now());
        match removed {
            Some(Modal::JoinConfirm { invite, .. }) => Some(invite),
            _ => Some(None),
        }
    }

    /// R99: the invite sheet `serial` goes, if it is the open one; the code it held, to cancel.
    fn take_invite_of(&mut self, serial: Option<u64>) -> Option<(Zeroizing<String>, u64)> {
        let open = self.ui.invite.as_ref().map(|s| s.serial);
        if serial.is_none() || open != serial {
            return None;
        }
        self.take_invite()
    }

    /// R98: records when the front join request became the front one, `now` for a new one. Join
    /// requests are always the first modals (R104), so the front one changes only when one is
    /// added to an empty queue of requests, when the front one leaves, or when a new session
    /// clears them.
    pub(super) fn note_front(&mut self, now: Instant) {
        let front = match self.ui.modals.front() {
            Some(Modal::JoinConfirm { request, .. }) => Some(*request),
            _ => None,
        };
        if self.front_request.map(|(r, _)| r) != front {
            self.front_request = front.map(|r| (r, now));
        }
    }

    /// `CoreEvent::JoinConfirm`: after the last queued request, in front of every other modal
    /// (Task 3), and a request for attention (R91). R99: the event names its vault only by name;
    /// the request belongs to the invite sheet open now if that sheet's vault has this name.
    pub(super) fn on_join_confirm(&mut self, mut modal: Modal) -> Vec<Followup> {
        if let Modal::JoinConfirm {
            vault_name, invite, ..
        } = &mut modal
        {
            *invite = self.ui.invite.as_ref().and_then(|sheet| {
                self.ui
                    .vaults
                    .iter()
                    .any(|v| v.summary.id == sheet.vault && v.summary.name == *vault_name)
                    .then_some(sheet.serial)
            });
        }
        let at = self
            .ui
            .modals
            .iter()
            .rposition(|m| matches!(m, Modal::JoinConfirm { .. }))
            .map_or(0, |i| i + 1);
        self.ui.modals.insert(at, modal);
        self.note_front(Instant::now());
        vec![Followup::Attention]
    }

    /// `CoreEvent::JoinConfirmClosed` (a timeout, a lock, the joiner went, a leave): the dialog
    /// leaves; when it was still there, its own invite sheet closes too (its invite was claimed,
    /// R99).
    pub(super) fn on_join_confirm_closed(&mut self, request: JoinRequestId) -> Vec<Followup> {
        let Some(sheet) = self.remove_request(request) else {
            return Vec::new();
        };
        match self.take_invite_of(sheet) {
            Some(code) => {
                self.late_invites.push(code);
                vec![Followup::CancelInvites]
            }
            None => Vec::new(),
        }
    }

    /// R92: the quit sequence drops every join request first (no answer is sent; core's shutdown
    /// rejects the joins).
    pub fn drop_join_confirms(&mut self) {
        self.ui
            .modals
            .retain(|m| !matches!(m, Modal::JoinConfirm { .. }));
        self.note_front(Instant::now());
    }

    // ------------------------------------------------------------------ the no-ack message

    /// `CoreEvent::JoinAdmittedNoAck` (R95): the message waits in its own queue.
    pub(super) fn on_no_ack(&mut self, device_name: String, vault_name: String) -> Vec<Followup> {
        self.ui.notices.push_back(NoAckNotice {
            device_name,
            vault_name,
        });
        Vec::new()
    }

    /// The front no-ack message: on the main window only (never on the lock or onboarding page),
    /// when no modal is in front of it.
    pub fn notice_vm(&self) -> Option<NoticeVm> {
        if self.ui.page != super::Page::Main || !self.ui.modals.is_empty() {
            return None;
        }
        let notice = self.ui.notices.front()?;
        Some(NoticeVm {
            device: notice.device_name.clone(),
            vault: notice.vault_name.clone(),
            label: no_ack_label(&notice.device_name, &notice.vault_name),
        })
    }

    /// "OK" on the message: the next one shows.
    pub fn dismiss_notice(&mut self) {
        self.ui.notices.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R106 (m9): the code of a ticket that stays in its slot is wiped (the slot's `Drop`).
    #[test]
    fn a_ticket_left_in_its_slot_is_wiped() {
        let slot = TicketSlot::default();
        slot.put(Ok(InviteTicket {
            code: "P2PASS1:SECRETCODE".into(),
            expires_at: 1,
        }));
        slot.wipe();
        match slot.take() {
            Some(Ok(ticket)) => assert_eq!(ticket.code, "", "the code is wiped"),
            _ => panic!("the ticket stays in the slot"),
        }
    }

    #[test]
    fn countdown_rounds_up_to_whole_seconds() {
        assert_eq!(countdown(600_000), "Expires in 10:00");
        assert_eq!(countdown(599_999), "Expires in 10:00");
        assert_eq!(countdown(599_000), "Expires in 9:59");
        assert_eq!(countdown(9_000), "Expires in 0:09");
        assert_eq!(countdown(1), "Expires in 0:01");
        assert_eq!(countdown(0), "Expires in 0:00");
    }

    #[test]
    fn sentences_of_the_spec() {
        assert_eq!(
            confirm_label("Mac B", "Work", Sas(123_456)),
            "Join request. Code: 123 456. Mac B wants to join Work. Code: 123 456 — does the \
             joining device show the same code? Allow?"
        );
        assert_eq!(
            no_ack_label("Mac B", "Work"),
            "Mac B was added to Work but may not have received the key. If it doesn't appear \
             in sync, create a new invite."
        );
    }
}
