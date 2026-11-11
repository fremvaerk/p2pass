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
//! from the fixed word, in a plain eliding text (R102).
//!
//! Task 10: "Scan QR" (spec §8: "join (scan QR via camera or paste string)"). The controller uses
//! the camera through [`ScanCamera`] (R107): the app's is the bridge's (AVFoundation, and the
//! preview to the window), the tests' a fake; no test opens a real camera. R110: the permission
//! comes first (not determined: the macOS prompt, and the camera starts on a grant; denied or
//! restricted: a text, and the paste field stays usable). The camera starts on the blocking pool
//! (it waits for the camera, R23). R108: the first invite code of a scan stops the camera, fills
//! the field (the same field and the same `Zeroizing` code as a paste, R97) and starts the join,
//! once. R109: the camera stops on that code, on "Paste code", on Cancel and every other close of
//! the sheet, on a new session (with the sheet) and at quit; the window's preview goes with it.
//! R115: a capture that ends without a stop (an error, an interruption, a stall) shows "The camera
//! could not start. Paste the code." and the scan stops.
//! R111: the scanned code is in no log, `Debug`, toast or error text.

use std::sync::{Arc, Mutex, Weak};

use zeroize::Zeroizing;

use super::vaults::vault_label;
use super::{AppController, Epoch, Followup};
use crate::core_api::{Error, Result, Sas, Transport, TransportError, VaultId, VaultSummary};
use crate::platform::camera::{CameraAccess, StartError};
use crate::runtime::RtHandle;

const NOT_INVITE: &str = "This is not a p2pass invite code.";
const REJECTED: &str = "Join was rejected";
/// A `RelayOnly` join failure: the request went out on a direct path that then moved to a relay,
/// or a direct-only join's path moved while it waited. Design §4.8 step 1: the inviter may have
/// burned the invite, and a new invite can go through the relay with consent.
const RELAY_MOVED: &str = "The connection moved to a relay. Create a new invite and try again.";
const UNREACHABLE: &str = "Could not reach the other Mac. Keep its invite open and try again.";
const LOST: &str = "The connection to the other Mac was lost. Create a new invite and try again.";
const JOIN_FAILED: &str = "Join failed. Try again with a new invite.";
/// The consent view: only a relayed path to the inviter exists (design §4.8 step 2).
const RELAY_CONSENT: &str = "Only a relayed path to the other Mac is available. Continue through a relay? The data stays end-to-end encrypted; the relay sees the IP addresses and the time. This also turns on relayed sync for this vault on this Mac.";
const WAITING: &str = "Waiting for the other Mac…";
// Task 10 (R110: the brief's texts, verbatim; no OS text, R85).
const CAMERA_OFF: &str = "Camera access is off. Allow it in System Settings → Privacy & Security → \
                          Camera, or paste the code.";
const NO_CAMERA: &str = "No camera found. Paste the code.";
const CAMERA_FAILED: &str = "The camera could not start. Paste the code.";
const CAMERA_ASKING: &str = "Waiting for camera access…";
const CAMERA_STARTING: &str = "Starting the camera…";
const CAMERA_RUNNING: &str = "Hold the invite QR code in front of the camera.";

/// R107: the camera of "Scan QR", as the controller sees it. The app's is the bridge's
/// (`bridge::scan::AppCamera`: AVFoundation through `platform::camera`, and the preview frames to
/// the window); the tests give a fake.
pub trait ScanCamera: Send + Sync {
    /// The camera permission now (a quick read, on the UI thread).
    fn access(&self) -> CameraAccess;
    /// Shows the macOS camera prompt; `done(granted)` runs once, on any thread.
    fn request_access(&self, done: Box<dyn FnOnce(bool) + Send>);
    /// Starts scan number `scan`: returns once the camera runs (its first frame came), or why it
    /// could not. It waits for the camera, so the controller calls it on the blocking pool.
    /// `on_code` gets the first invite code that the camera sees, and `on_end` the end of a capture
    /// that stopped without a stop (R115), each once, on another thread.
    fn start(
        &self,
        scan: u64,
        on_code: Box<dyn FnOnce(Zeroizing<String>) + Send>,
        on_end: Box<dyn FnOnce() + Send>,
    ) -> std::result::Result<ScanHandle, StartError>;
}

/// A running camera (R107). [`ScanHandle::stop`], or a drop, stops it and returns at once (R109:
/// the app's handle waits for the camera on another thread, never on the UI thread).
pub struct ScanHandle(Option<Box<dyn FnOnce() + Send>>);

impl ScanHandle {
    /// A handle that runs `stop` once, on `stop()` or on its drop.
    pub fn new(stop: impl FnOnce() + Send + 'static) -> ScanHandle {
        ScanHandle(Some(Box::new(stop)))
    }

    /// Stops the camera.
    pub fn stop(mut self) {
        if let Some(stop) = self.0.take() {
            stop();
        }
    }
}

impl Drop for ScanHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.0.take() {
            stop();
        }
    }
}

/// Where "Scan QR" is (Task 10). No `Debug`, no `Clone`: it can hold the running camera.
pub enum ScanState {
    /// No scan: the field shows; with the text of a scan that could not start (R110), if any.
    Off(Option<&'static str>),
    /// The macOS camera prompt is open (the permission was not determined).
    Asking,
    /// The camera starts (on the blocking pool); dropping the token cancels the start (R116).
    Starting(StartToken),
    /// The camera runs; its handle stops it.
    Running(ScanHandle),
}

/// R116, R119: the token of a camera start that runs on the blocking pool. It owns the start's
/// slot: a started camera goes into the slot (not only into the start's UI completion, which may
/// never run, at quit), and the UI thread adopts it from there (`scan_started`). When the scan
/// leaves "Starting" (it stops, its sheet closes, its session ends, the app quits), the token drops
/// and cancels the start: it takes a camera that is in the slot and stops it (the handle's stop
/// does not wait: off the UI thread), and a start that returns later stops its camera at once, on
/// the blocking pool. Whoever takes the camera first owns it; the other finds the slot empty.
pub struct StartToken(Arc<Mutex<StartSlot>>);

/// The slot of a camera start (`StartToken`).
#[derive(Default)]
struct StartSlot {
    cancelled: bool,
    camera: Option<ScanHandle>,
}

impl StartToken {
    /// A token, and the slot that the start fills.
    fn new() -> (StartToken, Arc<Mutex<StartSlot>>) {
        let slot = Arc::new(Mutex::new(StartSlot::default()));
        (StartToken(Arc::clone(&slot)), slot)
    }

    /// The started camera, taken out of the slot (the UI thread adopts it).
    fn adopt(&self) -> Option<ScanHandle> {
        slot(&self.0).camera.take()
    }

    /// The start put its camera into the slot.
    fn holds_camera(&self) -> bool {
        slot(&self.0).camera.is_some()
    }
}

impl Drop for StartToken {
    fn drop(&mut self) {
        let camera = {
            let mut slot = slot(&self.0);
            slot.cancelled = true;
            slot.camera.take()
        };
        if let Some(camera) = camera {
            camera.stop();
        }
    }
}

/// The start's slot, also after a panic elsewhere poisoned it.
fn slot(slot: &Mutex<StartSlot>) -> std::sync::MutexGuard<'_, StartSlot> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// R119: what the start does when the camera returns, on the blocking pool: a started camera goes
/// into the slot, or, when the start was cancelled meanwhile, stops at once (outside the slot's
/// lock). `Ok`: the camera is in the slot (or a cancel took it since).
fn start_into(
    slot_ref: &Mutex<StartSlot>,
    started: std::result::Result<ScanHandle, StartError>,
) -> std::result::Result<(), StartError> {
    let camera = started?;
    let mut held = slot(slot_ref);
    if held.cancelled {
        drop(held);
        camera.stop();
        return Err(StartError::Failed);
    }
    held.camera = Some(camera);
    Ok(())
}

/// The text of a scan that could not start (R110).
fn start_text(e: StartError) -> &'static str {
    match e {
        StartError::Denied => CAMERA_OFF,
        StartError::NoCamera => NO_CAMERA,
        StartError::Failed => CAMERA_FAILED,
    }
}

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
    /// Task 10: "Scan QR".
    pub scan: ScanState,
    /// The number of the sheet's scan (`AppController::scan_serial`) while it asks, starts or
    /// runs; 0 once it stopped. What an older scan sends (a permission answer, a started camera,
    /// a code, a preview frame) is dropped.
    pub scan_serial: u64,
    /// The scan whose code filled the field (0: none). The bridge writes `code` into the window's
    /// field once per number (R97).
    pub filled: u64,
}

impl JoinSheet {
    /// The sheet goes: its join stops, and its camera (R109).
    pub(super) fn stop(mut self) {
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
        self.stop_scan();
    }

    /// The scan stops (R109): the camera, if it runs, and the text of a scan that could not start.
    fn stop_scan(&mut self) {
        self.scan_serial = 0;
        if let ScanState::Running(camera) = std::mem::replace(&mut self.scan, ScanState::Off(None))
        {
            camera.stop();
        }
    }

    /// The scan stops and could not run: its text shows over the field (R110).
    fn scan_failed(&mut self, text: &'static str) {
        self.stop_scan();
        self.scan = ScanState::Off(Some(text));
    }

    /// A scan asks, starts or runs: the window shows the camera, not the field.
    fn scanning(&self) -> bool {
        !matches!(self.scan, ScanState::Off(_))
    }
}

/// Where a join is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum JoinStage {
    /// The field can be edited; the text of the last join that failed, if any.
    Edit { error: Option<&'static str> },
    /// `accept` found only a relayed path and sent no join request: the sheet asks the user to
    /// continue through a relay ("Continue" / "Cancel"). The code stays in `JoinSheet::code`.
    RelayConsent,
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
    /// The consent view shows instead of the field: `status` holds its text, and the buttons are
    /// "Continue" and "Cancel".
    pub relay_consent: bool,
    /// Task 10: the camera shows instead of the field (a scan asks, starts or runs).
    pub scanning: bool,
    /// The line under the camera while `scanning`; else the text of a scan that could not start
    /// (R110), or empty.
    pub scan_text: String,
    /// The scan whose code filled the field (`JoinSheet::filled`; 0: none).
    pub filled: u64,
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
        // The consent outcome has no text: it leads to `JoinStage::RelayConsent`.
        JoinEnd::Accept(Error::Locked | Error::RelayConsentRequired)
        | JoinEnd::Finish(Err(Error::Locked) | Ok(_)) => {
            return None;
        }
        JoinEnd::Accept(Error::Schema(_)) => NOT_INVITE,
        JoinEnd::Accept(Error::JoinRejected) | JoinEnd::Finish(Err(Error::JoinRejected)) => {
            REJECTED
        }
        JoinEnd::Accept(Error::Transport(TransportError::RelayOnly))
        | JoinEnd::Finish(Err(Error::Transport(TransportError::RelayOnly))) => RELAY_MOVED,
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
            scan: ScanState::Off(None),
            scan_serial: 0,
            filled: 0,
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
        Self::run_join(this, rt, Some(code));
    }

    /// "Continue" on the consent view: the same task as `join_with_code`, with `accept_relayed`
    /// and the code that the sheet kept. Nothing outside the consent view.
    pub fn continue_relayed(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        Self::run_join(this, rt, None);
    }

    /// "Cancel" on the consent view: back to the field, with the code kept; no join ran.
    pub fn cancel_relay(&mut self) {
        if let Some(sheet) = self
            .ui
            .join
            .as_mut()
            .filter(|s| s.stage == JoinStage::RelayConsent)
        {
            sheet.stage = JoinStage::Edit { error: None };
        }
    }

    /// The join task. `code`: the field's text (`accept`, from the `Edit` stage); none: the kept
    /// code of the consent view (`accept_relayed`).
    fn run_join(this: &Arc<Mutex<Self>>, rt: &RtHandle, code: Option<Zeroizing<String>>) {
        let relayed = code.is_none();
        let (node, accepted, serial, epoch) = {
            let mut c = Self::guard(this);
            let epoch = c.epoch;
            c.join_serial += 1;
            let serial = c.join_serial;
            let node = c.node.clone();
            let Some(sheet) = c.ui.join.as_mut().filter(|s| {
                if relayed {
                    s.stage == JoinStage::RelayConsent
                } else {
                    matches!(s.stage, JoinStage::Edit { .. })
                }
            }) else {
                return;
            };
            if let Some(code) = code {
                sheet.code = code;
            }
            if sheet.code.trim().is_empty() {
                return;
            }
            // R109: no camera runs during a join.
            sheet.stop_scan();
            sheet.serial = serial;
            sheet.stage = JoinStage::Connecting;
            (node, sheet.code.clone(), serial, epoch)
        };
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        let join = async move {
            // `accept` decodes the code here, on the runtime.
            let accepting = if relayed {
                node.invite().accept_relayed(&accepted).await
            } else {
                node.invite().accept(&accepted).await
            };
            let session = match accepting {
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
        if matches!(end, JoinEnd::Accept(Error::RelayConsentRequired)) {
            // No join request was sent: ask first. The code stays in the sheet.
            sheet.stage = JoinStage::RelayConsent;
        } else if let Some(text) = join_text(&end) {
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

    // ------------------------------------------------------------------ Task 10: "Scan QR"

    /// The camera of "Scan QR" (the bridge's, or a test's fake). Without one, a scan says "No
    /// camera found. Paste the code."
    pub fn set_camera(&mut self, camera: Arc<dyn ScanCamera>) {
        self.camera = Some(camera);
    }

    /// "Scan QR" (R110): with the permission, the camera starts; while it was not determined, the
    /// macOS prompt first; denied or restricted, its text (the field stays). Nothing without the
    /// sheet, while a join runs or once it succeeded, or while a scan asks, starts or runs.
    pub fn scan_join(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        // `start`: the slot of a camera start (none while the prompt asks).
        let (camera, serial, epoch, start) = {
            let mut c = Self::guard(this);
            c.scan_serial += 1;
            let (serial, epoch, camera) = (c.scan_serial, c.epoch, c.camera.clone());
            let Some(sheet) =
                c.ui.join
                    .as_mut()
                    .filter(|s| matches!(s.stage, JoinStage::Edit { .. }) && !s.scanning())
            else {
                return;
            };
            let Some(camera) = camera else {
                sheet.scan_failed(NO_CAMERA);
                return;
            };
            let ask = match camera.access() {
                CameraAccess::Authorized => false,
                CameraAccess::NotDetermined => true,
                CameraAccess::Denied | CameraAccess::Restricted => {
                    sheet.scan_failed(CAMERA_OFF);
                    return;
                }
            };
            sheet.scan_serial = serial;
            let slot = if ask {
                sheet.scan = ScanState::Asking;
                None
            } else {
                let (token, slot) = StartToken::new();
                sheet.scan = ScanState::Starting(token);
                Some(slot)
            };
            (camera, serial, epoch, slot)
        };
        if let Some(slot) = start {
            Self::start_scan(this, rt, camera, serial, slot);
            return;
        }
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        camera.request_access(Box::new(move |granted| {
            let rt = post.clone();
            post.post(move || Self::access_answered(&ctl, &rt, epoch, serial, granted));
        }));
    }

    /// The answer of the macOS prompt of scan `serial`, on the UI thread: a grant starts the
    /// camera, a refusal shows its text. An answer for a scan or session that has gone does
    /// nothing.
    fn access_answered(
        ctl: &Weak<Mutex<Self>>,
        rt: &RtHandle,
        epoch: Epoch,
        serial: u64,
        granted: bool,
    ) {
        let Some(this) = ctl.upgrade() else {
            return;
        };
        let (camera, hook) = {
            let mut c = Self::guard(&this);
            let (camera, hook) = (c.camera.clone(), c.on_change.clone());
            if c.epoch != epoch {
                return;
            }
            let Some(sheet) =
                c.ui.join
                    .as_mut()
                    .filter(|s| s.scan_serial == serial && matches!(s.scan, ScanState::Asking))
            else {
                return;
            };
            let start = if granted {
                let (token, slot) = StartToken::new();
                sheet.scan = ScanState::Starting(token);
                camera.map(|camera| (camera, slot))
            } else {
                sheet.scan_failed(CAMERA_OFF);
                None
            };
            (start, hook)
        };
        if let Some((camera, slot)) = camera {
            Self::start_scan(&this, rt, camera, serial, slot);
        }
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Starts the camera of scan `serial` on the blocking pool (R23: it waits for the camera). Its
    /// first code comes back to the UI thread (`code_scanned`); its handle goes into the start
    /// token's slot (R119), which the completion (`scan_started`) adopts; when the scan has gone
    /// meanwhile, the camera stops at once.
    fn start_scan(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        camera: Arc<dyn ScanCamera>,
        serial: u64,
        slot: Arc<Mutex<StartSlot>>,
    ) {
        let epoch = Self::guard(this).epoch;
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        let on_end: Box<dyn FnOnce() + Send> = {
            let (ctl, post) = (Weak::clone(&ctl), post.clone());
            Box::new(move || post.post(move || Self::capture_ended(&ctl, epoch, serial)))
        };
        let on_code: Box<dyn FnOnce(Zeroizing<String>) + Send> = Box::new(move |code| {
            let rt = post.clone();
            post.post(move || Self::code_scanned(&ctl, &rt, epoch, serial, code));
        });
        Self::dispatch_blocking_finally(
            this,
            rt,
            // R119: the started camera goes into the token's slot; a cancelled start's camera
            // stops here. The completion adopts it from the slot, or finds the scan gone.
            move || start_into(&slot, camera.start(serial, on_code, on_end)),
            move |c| c.scan_start_ended(serial),
            move |c, started| c.scan_started(serial, started),
        );
    }

    /// The end of the camera start of scan `serial`, in every completion (R59 shape): a scan that
    /// still starts shows the start failure, and `scan_started` (it runs after this) replaces it
    /// with the result at once; only after a panic does it stay (its toast says so too).
    fn scan_start_ended(&mut self, serial: u64) -> Vec<Followup> {
        // A start whose camera is in the slot succeeded: `scan_started` adopts it.
        if let Some(sheet) = self.ui.join.as_mut().filter(|s| {
            s.scan_serial == serial
                && matches!(&s.scan, ScanState::Starting(token) if !token.holds_camera())
        }) {
            sheet.scan = ScanState::Off(Some(CAMERA_FAILED));
        }
        Vec::new()
    }

    /// The camera of scan `serial` runs (it is adopted from the start token's slot, R119), or could
    /// not start. When the scan has stopped meanwhile (Paste, Cancel, its code, a new session: each
    /// sets the sheet's scan number to 0 or drops the sheet), its token has taken the camera out of
    /// the slot and stopped it already: nothing is left here.
    fn scan_started(
        &mut self,
        serial: u64,
        started: std::result::Result<(), StartError>,
    ) -> Vec<Followup> {
        let Some(sheet) = self.ui.join.as_mut().filter(|s| s.scan_serial == serial) else {
            return Vec::new();
        };
        match started {
            Ok(()) => {
                let camera = match &sheet.scan {
                    ScanState::Starting(token) => token.adopt(),
                    _ => None,
                };
                match camera {
                    Some(camera) => sheet.scan = ScanState::Running(camera),
                    None => sheet.scan_failed(CAMERA_FAILED),
                }
            }
            Err(e) => sheet.scan_failed(start_text(e)),
        }
        Vec::new()
    }

    /// R115: the capture of scan `serial` ended without a stop (posted by its camera): in the
    /// session it started in, and while that scan shows, "The camera could not start. Paste the
    /// code." and the scan stops (its camera, its later frames, the preview at the render).
    fn capture_ended(ctl: &Weak<Mutex<Self>>, epoch: Epoch, serial: u64) {
        let Some(this) = ctl.upgrade() else {
            return;
        };
        let hook = {
            let mut c = Self::guard(&this);
            if c.epoch != epoch {
                return;
            }
            let hook = c.on_change.clone();
            let Some(sheet) = c.ui.join.as_mut().filter(|s| {
                s.scan_serial == serial
                    && matches!(s.scan, ScanState::Starting(_) | ScanState::Running(_))
            }) else {
                return;
            };
            sheet.scan_failed(CAMERA_FAILED);
            hook
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The first code of scan `serial`, posted by its camera thread: in the session it started
    /// in, `scan_found`, then the window renders.
    fn code_scanned(
        ctl: &Weak<Mutex<Self>>,
        rt: &RtHandle,
        epoch: Epoch,
        serial: u64,
        code: Zeroizing<String>,
    ) {
        let Some(this) = ctl.upgrade() else {
            return;
        };
        if Self::guard(&this).epoch != epoch {
            return;
        }
        Self::scan_found(&this, rt, serial, code);
        let hook = Self::guard(&this).on_change.clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The first invite code of scan `serial` (R108): the camera stops (R109), the code fills the
    /// field (R97: the window shows it, `JoinSheet::filled`) and the join starts, once. A code of
    /// another scan, or one that comes after the scan stopped, does nothing. Public so that a test
    /// can give a second code.
    pub fn scan_found(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        serial: u64,
        code: Zeroizing<String>,
    ) {
        {
            let mut c = Self::guard(this);
            let Some(sheet) = c.ui.join.as_mut().filter(|s| {
                s.scan_serial == serial
                    && matches!(s.scan, ScanState::Starting(_) | ScanState::Running(_))
                    && matches!(s.stage, JoinStage::Edit { .. })
            }) else {
                return;
            };
            sheet.stop_scan();
            sheet.filled = serial;
        }
        Self::join_with_code(this, rt, code);
    }

    /// "Paste code", and the quit (R109): the scan stops, with its camera and its text.
    pub fn stop_scan(&mut self) {
        if let Some(sheet) = self.ui.join.as_mut() {
            sheet.stop_scan();
        }
    }

    /// Scan `serial` shows the camera: the preview frames of that scan go to the window (R108),
    /// on the main window only (R50).
    pub fn scan_shows(&self, serial: u64) -> bool {
        self.ui.page == super::Page::Main
            && self.ui.join.as_ref().is_some_and(|s| {
                serial != 0
                    && s.scan_serial == serial
                    && matches!(s.scan, ScanState::Starting(_) | ScanState::Running(_))
            })
    }

    /// Cancel, Escape or Done: the sheet closes with no text; a join that runs is aborted (its
    /// `JoinSession` drops, and the inviter's dialog closes), and the camera stops (R109).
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
            relay_consent: sheet.stage == JoinStage::RelayConsent,
            scanning: sheet.scanning(),
            scan_text: match &sheet.scan {
                ScanState::Off(text) => text.unwrap_or_default(),
                ScanState::Asking => CAMERA_ASKING,
                ScanState::Starting(_) => CAMERA_STARTING,
                ScanState::Running(_) => CAMERA_RUNNING,
            }
            .to_owned(),
            filled: sheet.filled,
        };
        match &sheet.stage {
            JoinStage::Edit { error } => {
                vm.status = error.unwrap_or_default().to_owned();
                vm.error = error.is_some();
                // While the camera shows, "Join" waits for its code.
                vm.can_join = !vm.scanning && !sheet.code.trim().is_empty();
            }
            JoinStage::RelayConsent => vm.status = RELAY_CONSENT.to_owned(),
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
