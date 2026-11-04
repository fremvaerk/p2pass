//! The app controller: pure Rust, no Slint types. It turns core events and core calls into the
//! [`UiState`] that the bridge shows (plan 1D Architecture).
//!
//! Threads (R2, R13, R23). The controller lives in an `Arc<Mutex<_>>` and is used on the UI
//! thread. Every core call goes through [`AppController::dispatch_blocking`] or
//! [`AppController::dispatch`]: the call runs on the runtime, and its result comes back to the
//! UI thread, where it is applied only if the session [`Epoch`] is still the one the call
//! started in.
//!
//! - Synchronous core calls (anything on `Core` or its vault, entry or settings APIs: they can
//!   derive a key, touch the keychain or wait on the store mutex) use `dispatch_blocking`, which
//!   runs them on tokio's blocking pool. They must never occupy the two async workers: the node,
//!   the event pump and the timers need those.
//! - Async `Node` and invite calls (`leave`, `invite().accept`, `JoinSession::finish`, the
//!   `OnlineCheck`) use `dispatch`, which runs the future on an async worker.
//! - The plan keeps three short core calls on the UI thread: `lock_state()` (here, in `new` and
//!   `on_events_lagged`; in `lock.rs`, where [`AppController::lock`] decides on it, R28) and
//!   `lock()` (`AppController::lock_now`, `lock.rs`). They read or swap the core state only; no
//!   store mutex, no KDF, no keychain.
//!
//! Method shape (review N2), for this module and every later one: a method that starts core
//! work is an associated function `fn name(this: &Arc<Mutex<Self>>, rt: &RtHandle, ..)`. It
//! takes the guard, reads what it needs and sets `busy`, drops the guard, then calls
//! `dispatch_blocking` or `dispatch`. A `&mut self` method never calls them; it returns
//! `Vec<Followup>` when it needs core work, and the caller runs them with
//! [`AppController::run_followups`] after it drops the guard (the std `Mutex` is not
//! reentrant). An `apply` closure is `&mut self` too: it returns its followups, and the
//! completion runs them after it drops the guard.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::broadcast::error::RecvError;
use zeroize::Zeroizing;

use crate::core_api::{
    CoreEvent, EntryId, FolderFilter, JoinRequestId, Kind, LockState, Node, Sas, Transport, VaultId,
};
use crate::runtime::RtHandle;

mod lock;

/// How the controller asks "is the home relay connected?" (`IrohTransport::online`; tests:
/// always true).
pub type OnlineCheck =
    Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Called on the UI thread after the controller changed [`UiState`] outside a UI callback: an
/// applied completion, or a core event. The bridge re-renders in it.
pub type ChangeHook = Arc<dyn Fn() + Send + Sync>;

/// The toast of a core call that panicked (R22).
const PANIC_TOAST: &str = "Something went wrong. Try again.";

/// The type of an absent `finish` (`dispatch_blocking_finally`).
type Finish<C> = fn(&mut C) -> Vec<Followup>;

pub struct AppController<T: Transport> {
    node: Node<T>,
    #[expect(
        dead_code,
        reason = "Task 9 asks for the relay before it makes an invite"
    )]
    online: OnlineCheck,
    epoch: Epoch,
    /// Set by the bridge (`set_on_change`); tests have none.
    on_change: Option<ChangeHook>,
    /// A `lock()` came while a setup ran (R28): the lock runs when the setup ends. It survives
    /// `new_session()`.
    lock_after_setup: bool,
    pub ui: UiState,
}

/// The session counter (R13). It changes only in `new_session()`: on `lock()` (Task 4, also from
/// idle and sleep, Task 11), on `CoreEvent::Locked` and on an event lag (R14).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Epoch(pub u64);

/// Core work that a `&mut self` method asks for (it cannot call `dispatch_blocking` or
/// `dispatch` itself: the bridge holds the std `Mutex` guard, which is not reentrant). The
/// bridge runs them with `run_followups` after it drops the guard. Later tasks add variants.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Followup {
    ReloadAll,
    ReloadVaults,
    ReloadRows(VaultId),
    ReloadSummary(VaultId),
    ReloadStatus,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Onboarding,
    Lock,
    Main,
}

/// Everything the UI shows. The entry state (`clear_entry_state`) goes on every lock.
///
/// No `Debug`: `revealed` holds a secret.
pub struct UiState {
    pub page: Page,
    pub selected_vault: Option<VaultId>,
    pub selected_folder: FolderFilter,
    pub selected_kind: Option<Kind>,
    pub selected_entry: Option<EntryId>,
    pub query: String,
    /// The one revealed value: entry, field name, value.
    pub revealed: Option<(EntryId, String, Zeroizing<String>)>,
    pub edit: Option<EditForm>,
    /// The front modal shows; the others wait behind it.
    pub modals: VecDeque<Modal>,
    pub toast: Option<String>,
    pub busy: bool,
    /// The last `OnlineCheck` result; `None` before the first (Task 5).
    pub relay_online: Option<bool>,
    /// The message under the onboarding fields: an empty or mismatched password, or a failed
    /// setup.
    pub setup_error: Option<String>,
    /// The message under the lock-screen field: "Wrong password", or a failed unlock.
    pub lock_error: Option<String>,
    /// A setup runs (R28). Unlike `busy`, it survives `new_session()` (an event lag, R14): the
    /// onboarding form stays busy until the setup ends, so no second setup can start. The setup's
    /// completion (in any session) or its `Unlocked` event, whichever comes first, clears it.
    /// The bridge shows `busy || setup_in_flight`.
    pub setup_in_flight: bool,
}

impl UiState {
    fn new(page: Page) -> UiState {
        UiState {
            page,
            selected_vault: None,
            selected_folder: FolderFilter::All,
            selected_kind: None,
            selected_entry: None,
            query: String::new(),
            revealed: None,
            edit: None,
            modals: VecDeque::new(),
            toast: None,
            busy: false,
            relay_online: None,
            setup_error: None,
            lock_error: None,
            setup_in_flight: false,
        }
    }
}

/// The open edit form. `VaultId` has no `Default`, so the target sits here and not in the
/// per-kind payloads.
pub struct EditForm {
    pub vault: VaultId,
    /// `None`: a new entry.
    pub entry: Option<EntryId>,
    pub folder: Option<EntryId>,
    pub kind: KindForm,
}

/// One payload per kind. Task 6 adds the fields of the first five, Task 7 those of `SecretForm`.
pub enum KindForm {
    Login(LoginForm),
    SshKey(SshKeyForm),
    Card(CardForm),
    Identity(IdentityForm),
    Passkey(PasskeyForm),
    Secret(SecretForm),
}

#[derive(Default)]
pub struct LoginForm {}
#[derive(Default)]
pub struct SshKeyForm {}
#[derive(Default)]
pub struct CardForm {}
#[derive(Default)]
pub struct IdentityForm {}
#[derive(Default)]
pub struct PasskeyForm {}
#[derive(Default)]
pub struct SecretForm {}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Modal {
    /// Task 9.
    JoinConfirm {
        request: JoinRequestId,
        device_name: String,
        vault_name: String,
        sas: Sas,
    },
    /// Task 9.
    Info(String),
    Confirm {
        text: String,
        action: ConfirmAction,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConfirmAction {
    /// Task 6.
    DeleteEntry { vault: VaultId, entry: EntryId },
    /// Task 8.
    DeleteFolder { vault: VaultId, folder: EntryId },
    /// Task 8.
    MoveToVault {
        from: VaultId,
        entry: EntryId,
        to: VaultId,
    },
    /// Task 9.
    LeaveVault(VaultId),
}

/// What reached the UI thread from the event pump.
enum Delivery {
    Event(CoreEvent),
    Lagged,
}

/// How a dispatched call ended, on the runtime side.
enum Outcome<R> {
    Done(R),
    Panicked,
    /// The runtime shuts down (the app quits).
    Cancelled,
}

impl<R> Outcome<R> {
    /// R22: a panic is printed here, on the runtime, whatever the epoch.
    fn of(joined: Result<R, tokio::task::JoinError>) -> Outcome<R> {
        match joined {
            Ok(result) => Outcome::Done(result),
            Err(e) if e.is_panic() => {
                eprintln!(
                    "p2pass-desktop: a core call panicked: {}",
                    panic_text(e.into_panic())
                );
                Outcome::Panicked
            }
            Err(_) => Outcome::Cancelled,
        }
    }
}

impl<T: Transport> AppController<T> {
    /// The page follows the core state now (`Core::open` never unlocks, so not `Main` at start).
    pub fn new(node: Node<T>, online: OnlineCheck) -> Self {
        let page = page_for(node.core().lock_state());
        AppController {
            node,
            online,
            epoch: Epoch(0),
            on_change: None,
            lock_after_setup: false,
            ui: UiState::new(page),
        }
    }

    /// The bridge's re-render, called after each applied completion and each core event.
    pub fn set_on_change(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.on_change = Some(Arc::new(hook));
    }

    /// The rules of "Core and net-iroh API as built" (event order): a `Locked` ends the
    /// session; the events of unlock processing come before `Unlocked`, which reloads
    /// everything; `EntriesChanged` can come after `Locked`.
    pub fn handle_event(&mut self, ev: CoreEvent) -> Vec<Followup> {
        let main = self.ui.page == Page::Main;
        match ev {
            CoreEvent::Locked => {
                // Selection, query, revealed value, edit form, list models, every modal (core
                // closes its join dialogs on lock and burns every invite), busy and any unlock
                // in progress go.
                self.new_session();
                self.ui.page = Page::Lock;
                Vec::new()
            }
            CoreEvent::Unlocked => {
                // R28: a setup that runs has ended with this event; a lock that came during it
                // runs now, instead of the main window.
                self.ui.setup_in_flight = false;
                if std::mem::take(&mut self.lock_after_setup) {
                    self.lock_now();
                    return Vec::new();
                }
                // The `VaultsChanged` / `QuarantineChanged` of unlock processing came before
                // this event; the full reload covers them.
                self.ui.page = Page::Main;
                vec![Followup::ReloadAll]
            }
            CoreEvent::EntriesChanged { vault } | CoreEvent::QuarantineChanged { vault, .. } => {
                if main {
                    vec![Followup::ReloadRows(vault)]
                } else {
                    Vec::new()
                }
            }
            // Task 5 drops the status of a vault that is no longer listed in this reload, and
            // Task 9 reloads Settings → Devices.
            CoreEvent::VaultsChanged => vec![Followup::ReloadVaults],
            CoreEvent::ForkDetected { vault, .. } => {
                // Core sends no `VaultsChanged` with it. The summary refreshes the fork banner
                // (Task 5) and the own-identity warning near the edit controls (Task 6). While
                // not on the main window, the `Unlocked` reload covers it.
                if main {
                    vec![Followup::ReloadSummary(vault)]
                } else {
                    Vec::new()
                }
            }
            // Task 5: the vault's status line, and the window banner.
            CoreEvent::SyncStatus { .. } | CoreEvent::LanBlocked { .. } => Vec::new(),
            CoreEvent::JoinConfirm {
                request,
                device_name,
                vault_name,
                sas,
            } => {
                // After the last queued request, in front of every other modal.
                let at = self
                    .ui
                    .modals
                    .iter()
                    .rposition(|m| matches!(m, Modal::JoinConfirm { .. }))
                    .map_or(0, |i| i + 1);
                self.ui.modals.insert(
                    at,
                    Modal::JoinConfirm {
                        request,
                        device_name,
                        vault_name,
                        sas,
                    },
                );
                Vec::new()
            }
            CoreEvent::JoinConfirmClosed { request } => {
                self.ui.modals.retain(
                    |m| !matches!(m, Modal::JoinConfirm { request: r, .. } if *r == request),
                );
                Vec::new()
            }
            CoreEvent::JoinAdmittedNoAck {
                device_name,
                vault_name,
            } => {
                self.ui.modals.push_back(Modal::Info(format!(
                    "{device_name} was added to {vault_name} but may not have received the \
                     key. If it doesn't appear in sync, create a new invite."
                )));
                Vec::new()
            }
        }
    }

    /// R14: the event receiver fell behind, so a `Locked` may be lost. A new session (entry
    /// state must not stay on screen), then the page from `core.lock_state()`, then reloads of
    /// only what that state allows.
    pub fn on_events_lagged(&mut self) -> Vec<Followup> {
        self.new_session();
        self.ui.page = page_for(self.node.core().lock_state());
        self.page_followups()
    }

    /// Selection (vault, folder, kind, entry), query, revealed value, edit form, list models,
    /// every modal and the toast (it can name an entry).
    pub fn clear_entry_state(&mut self) {
        let ui = &mut self.ui;
        ui.selected_vault = None;
        ui.selected_folder = FolderFilter::All;
        ui.selected_kind = None;
        ui.selected_entry = None;
        ui.query.clear();
        // `Zeroizing`: the value is wiped on drop.
        ui.revealed = None;
        ui.edit = None;
        ui.modals.clear();
        ui.toast = None;
        // Task 5: the list models.
    }

    /// Every epoch change goes through here (R13, review N1): epoch + 1, `clear_entry_state()`,
    /// `ui.busy = false`, and the lock screen back to idle (field enabled, no error text, no
    /// unlock or Touch ID attempt shown; Task 12 adds its fields to this reset). The bridge
    /// renders the new epoch, and every mounted `PasswordField` empties and conceals itself
    /// (R25), also when the page stays the same. A setup in flight and a lock kept for its end
    /// stay (R28): they end with the setup. R17: it also clears the clipboard if it still holds
    /// the value p2pass put there.
    fn new_session(&mut self) {
        self.epoch = Epoch(self.epoch.0 + 1);
        self.clear_entry_state();
        // The field of the lock screen (and of onboarding) is enabled again: it is `!busy`.
        self.ui.busy = false;
        self.ui.lock_error = None;
        self.ui.setup_error = None;
        // Task 12: the Touch ID attempt goes back to idle here.
        // R17, Task 6: clear the clipboard here if it still holds p2pass's value. Not through
        // `dispatch_blocking` or `dispatch`: an epoch change must never cancel that clear.
    }

    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// What a page loads when it comes back without its events (start, R14): `ReloadStatus`
    /// always, `ReloadAll` only on the main window.
    pub(crate) fn page_followups(&self) -> Vec<Followup> {
        let mut followups = vec![Followup::ReloadStatus];
        if self.ui.page == Page::Main {
            followups.push(Followup::ReloadAll);
        }
        followups
    }

    /// The controller behind `this`, also after a panic on the UI thread poisoned it.
    pub(crate) fn guard(this: &Mutex<Self>) -> MutexGuard<'_, Self> {
        this.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The way the UI makes a synchronous core call (R13, R23): captures `epoch()`, runs `f` on
    /// tokio's blocking pool (`spawn_blocking`, threads named `p2pass-rt`), and on the UI thread
    /// calls `apply` only if the epoch is still the same. Otherwise the result is dropped (a
    /// secret in it zeroizes on drop) before any model update or effect. The followups that
    /// `apply` returns run after the guard is dropped. Call it without holding the guard.
    ///
    /// R22: a panic in `f` does not leave `busy` on. In the same session the completion sets
    /// `busy = false` and the toast "Something went wrong. Try again."; the panic goes to
    /// stderr.
    pub fn dispatch_blocking<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        f: impl FnOnce() -> R + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        Self::spawn_blocking_call(this, rt, f, None::<Finish<Self>>, apply);
    }

    /// `dispatch_blocking`, plus `finish`: it runs in every completion of the call, also a stale
    /// one and after a panic (not when the runtime shuts down), under the guard and before the
    /// epoch check; it does not see the result. It is for state that ends with the call whatever
    /// the session: the setup in flight (R28). Its followups run with those of `apply`. When
    /// `finish` starts a new session, `apply` is skipped as for any stale result.
    pub(crate) fn dispatch_blocking_finally<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        f: impl FnOnce() -> R + Send + 'static,
        finish: impl FnOnce(&mut Self) -> Vec<Followup> + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        Self::spawn_blocking_call(this, rt, f, Some(finish), apply);
    }

    fn spawn_blocking_call<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        f: impl FnOnce() -> R + Send + 'static,
        finish: Option<impl FnOnce(&mut Self) -> Vec<Followup> + Send + 'static>,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        let epoch = Self::guard(this).epoch;
        let ctl = Arc::clone(this);
        let then = rt.clone();
        rt.spawn_ui(
            async move { Outcome::of(tokio::task::spawn_blocking(f).await) },
            move |outcome| Self::complete(&ctl, &then, epoch, outcome, finish, apply),
        );
    }

    /// The way the UI makes an async `Node` or invite call: as `dispatch_blocking`, but `fut`
    /// runs on an async `p2pass-rt` worker. A synchronous core call never goes here (R23).
    pub fn dispatch<R: Send + 'static>(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        fut: impl Future<Output = R> + Send + 'static,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup> + Send + 'static,
    ) {
        let epoch = Self::guard(this).epoch;
        let ctl = Arc::clone(this);
        let then = rt.clone();
        rt.spawn_ui(
            async move { Outcome::of(tokio::spawn(fut).await) },
            move |outcome| Self::complete(&ctl, &then, epoch, outcome, None::<Finish<Self>>, apply),
        );
    }

    /// The UI-thread half of `dispatch`, `dispatch_blocking` and `dispatch_blocking_finally`.
    fn complete<R>(
        ctl: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        epoch: Epoch,
        outcome: Outcome<R>,
        finish: Option<impl FnOnce(&mut Self) -> Vec<Followup>>,
        apply: impl FnOnce(&mut Self, R) -> Vec<Followup>,
    ) {
        let result = match outcome {
            Outcome::Done(result) => Some(result),
            Outcome::Panicked => None,
            // The runtime shuts down (the app quits): nothing runs.
            Outcome::Cancelled => return,
        };
        let mut c = Self::guard(ctl);
        let finished = finish.is_some();
        let mut followups = finish.map_or_else(Vec::new, |finish| finish(&mut c));
        if c.epoch != epoch {
            // A stale result: dropped here, before any update. Only `finish` may have changed
            // the state; then the UI renders it.
            let hook = c.on_change.clone().filter(|_| finished);
            drop(c);
            drop(result);
            Self::run_followups(ctl, rt, followups);
            if let Some(hook) = hook {
                hook();
            }
            return;
        }
        followups.extend(match result {
            Some(result) => apply(&mut c, result),
            None => {
                c.ui.busy = false;
                c.ui.toast = Some(PANIC_TOAST.into());
                Vec::new()
            }
        });
        let hook = c.on_change.clone();
        drop(c);
        Self::run_followups(ctl, rt, followups);
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Runs each followup through `dispatch_blocking` (every reload is a synchronous core
    /// read). The caller does not hold the guard.
    ///
    /// Task 3 has no view models, so each completion only drops what it read; Task 5 maps the
    /// results into the vault list, the rows, the status lines and the banners. Background
    /// reloads do not set `busy`.
    pub fn run_followups(this: &Arc<Mutex<Self>>, rt: &RtHandle, followups: Vec<Followup>) {
        if followups.is_empty() {
            return;
        }
        let (node, selected) = {
            let c = Self::guard(this);
            (c.node.clone(), c.ui.selected_vault)
        };
        for followup in followups {
            let node = node.clone();
            match followup {
                // Task 5: the vault list and the rows of the selected vault (and the
                // diagnostics, Task 4a).
                Followup::ReloadAll | Followup::ReloadVaults => Self::dispatch_blocking(
                    this,
                    rt,
                    move || node.core().vault().list(),
                    |_, _vaults| Vec::new(),
                ),
                // Task 5: the rows of the selected vault only. `list` takes about 85 ms at
                // 10,000 entries (1A carry-forward).
                Followup::ReloadRows(vault) if selected == Some(vault) => Self::dispatch_blocking(
                    this,
                    rt,
                    move || node.core().entry().list(vault, FolderFilter::All),
                    |_, _rows| Vec::new(),
                ),
                Followup::ReloadRows(_) => {}
                // Task 5: the fork banner of `vault`; Task 6: the own-identity warning.
                Followup::ReloadSummary(vault) => Self::dispatch_blocking(
                    this,
                    rt,
                    move || {
                        let vaults = node.core().vault().list();
                        vaults.map(|all| all.into_iter().find(|v| v.id == vault))
                    },
                    |_, _summary| Vec::new(),
                ),
                // Task 5: the LAN banner and the status line of each vault. While locked the
                // vault list is `Err(Locked)`, so only the LAN state loads.
                Followup::ReloadStatus => Self::dispatch_blocking(
                    this,
                    rt,
                    move || {
                        let vaults = node.core().vault().list().unwrap_or_default();
                        let status: Vec<_> = vaults
                            .iter()
                            .map(|v| (v.id, node.sync_status(v.id)))
                            .collect();
                        (node.lan_blocked(), status)
                    },
                    |_, _status| Vec::new(),
                ),
            }
        }
    }

    /// The event pump of the bridge and of the test rig. It subscribes to `core.events()` now,
    /// and a task on `rt` posts each event to the UI thread, in order. There, under the guard,
    /// `handle_event` runs (`on_events_lagged` on `RecvError::Lagged`); then, without the
    /// guard, `run_followups` and the change hook. The task ends when the controller is gone.
    pub fn forward_events(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let mut events = Self::guard(this).node.core().events();
        let ctl = Arc::downgrade(this);
        let post = rt.clone();
        rt.spawn(async move {
            loop {
                let delivery = match events.recv().await {
                    Ok(ev) => Delivery::Event(ev),
                    Err(RecvError::Lagged(_)) => Delivery::Lagged,
                    Err(RecvError::Closed) => return,
                };
                if ctl.strong_count() == 0 {
                    return;
                }
                let ctl = Weak::clone(&ctl);
                let rt = post.clone();
                post.post(move || Self::deliver(&ctl, &rt, delivery));
            }
        });
    }

    /// The UI-thread half of `forward_events`.
    fn deliver(ctl: &Weak<Mutex<Self>>, rt: &RtHandle, delivery: Delivery) {
        let Some(ctl) = ctl.upgrade() else {
            return;
        };
        let (followups, hook) = {
            let mut c = Self::guard(&ctl);
            let followups = match delivery {
                Delivery::Event(ev) => c.handle_event(ev),
                Delivery::Lagged => c.on_events_lagged(),
            };
            (followups, c.on_change.clone())
        };
        Self::run_followups(&ctl, rt, followups);
        if let Some(hook) = hook {
            hook();
        }
    }
}

fn page_for(state: LockState) -> Page {
    match state {
        LockState::NeedsSetup => Page::Onboarding,
        LockState::Locked => Page::Lock,
        LockState::Unlocked => Page::Main,
    }
}

/// The message of a panic payload (`panic!` gives a `&str` or a `String`).
fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(text) => *text,
        Err(payload) => payload
            .downcast_ref::<&str>()
            .map_or_else(|| "(no message)".to_owned(), |text| (*text).to_owned()),
    }
}
