//! The bridge: wires the [`AppController`] to the Slint `AppWindow` (plan 1D Architecture). It
//! maps [`UiState`] to the window's properties and models, and wires each Slint callback to one
//! controller method.
//!
//! Every core call goes through `AppController::dispatch_blocking` (synchronous core calls, on
//! the blocking pool, R23) or `AppController::dispatch` (async `Node` and invite calls): core
//! work on `p2pass-rt`, the model update on the UI thread, stale results dropped (R13). The node
//! runs on the runtime threads too (1B carry-forward): during a first sync the store mutex can
//! make a UI call wait, and on an unsigned build a keychain prompt blocks a blocking-pool
//! thread, so UI calls show `busy` and never block the UI thread.

use std::sync::{Arc, Mutex, Weak};

use p2pass_net_iroh::IrohTransport;
use slint::{ComponentHandle, SharedString};
use zeroize::Zeroizing;

use crate::controller::{AppController, Page};
use crate::runtime::{Rt, RtHandle};
use crate::{AppWindow, Page as UiPage, Session};

type Ctl = AppController<IrohTransport>;

/// Connects `ctl` to `app`, on the UI thread before `app.run()`:
///
/// - the change hook: after each applied completion and each core event, `render`;
/// - the event pump (`AppController::forward_events`): `core.events()` to `handle_event` on the
///   UI thread, then, without the guard, `run_followups`;
/// - the state that events sent before the subscription announced (`LanBlocked`,
///   `SyncStatus`) is read again: the followups of the current page;
/// - the Slint callbacks, one controller method each (Tasks 5–12 add theirs here).
///
/// The pump, the hook and the callbacks hold weak references: the caller keeps `ctl` while the
/// window runs.
pub fn install(app: &AppWindow, ctl: Arc<Mutex<Ctl>>, rt: &Rt) {
    let rt = rt.handle();
    {
        let app = app.as_weak();
        let weak_ctl = Arc::downgrade(&ctl);
        AppController::guard(&ctl).set_on_change(move || {
            // On the UI thread; `upgrade` fails on any other.
            if let (Some(app), Some(ctl)) = (app.upgrade(), weak_ctl.upgrade()) {
                render(&app, &AppController::guard(&ctl));
            }
        });
    }
    AppController::forward_events(&ctl, &rt);
    let followups = AppController::guard(&ctl).page_followups();
    AppController::run_followups(&ctl, &rt, followups);
    install_callbacks(app, &ctl, &rt);
    render(app, &AppController::guard(&ctl));
}

/// The Slint callbacks of Task 4. Each calls its controller method without holding the guard
/// (the method takes it), then renders. A password is copied out of the Slint string into a
/// `Zeroizing<String>` at once; the `SharedString` itself belongs to Slint and is not wiped.
fn install_callbacks(app: &AppWindow, ctl: &Arc<Mutex<Ctl>>, rt: &RtHandle) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    app.on_setup({
        let link = link.clone();
        move |password, confirm| {
            link.call(|ctl, rt| {
                AppController::setup(ctl, rt, secret(&password), secret(&confirm));
            });
        }
    });
    app.on_unlock_password({
        let link = link.clone();
        move |password| {
            link.call(|ctl, rt| AppController::unlock_password(ctl, rt, secret(&password)));
        }
    });
    app.on_lock(move || {
        // No core work beyond `core.lock()`, so no followups.
        link.call(|ctl, _| AppController::guard(ctl).lock());
    });
}

/// What a Slint callback holds: weak references to the window and the controller.
#[derive(Clone)]
struct Link {
    app: slint::Weak<AppWindow>,
    ctl: Weak<Mutex<Ctl>>,
    rt: RtHandle,
}

impl Link {
    /// Runs `f` on the controller, then renders. Does nothing once the controller is gone.
    fn call(&self, f: impl FnOnce(&Arc<Mutex<Ctl>>, &RtHandle)) {
        let Some(ctl) = self.ctl.upgrade() else {
            return;
        };
        f(&ctl, &self.rt);
        if let Some(app) = self.app.upgrade() {
            render(&app, &AppController::guard(&ctl));
        }
    }
}

fn secret(text: &SharedString) -> Zeroizing<String> {
    Zeroizing::new(text.as_str().to_owned())
}

/// Maps the controller's state to the properties and models of `app`: the session, the page,
/// `busy`, the toast and the messages of the lock and onboarding screens (Task 4); Task 5 adds
/// the lists, and so on.
///
/// It runs with the controller guard held (Task 3 review m7): it never calls back into the
/// controller, and no property it sets has a `changed` handler that calls a Rust callback (the
/// `PasswordField` handler on `Session.epoch` only clears the field, after this call returns).
fn render(app: &AppWindow, c: &Ctl) {
    // R25: every `new_session()` changes the epoch; each mounted `PasswordField` then empties and
    // conceals itself. Only a change matters, so the epoch wraps into the Slint `int`.
    app.global::<Session>()
        .set_epoch((c.epoch().0 & 0x7FFF_FFFF) as i32);
    let ui = &c.ui;
    app.set_page(match ui.page {
        Page::Onboarding => UiPage::Onboarding,
        Page::Lock => UiPage::Lock,
        Page::Main => UiPage::Main,
    });
    // R28: a setup in flight keeps its form busy, also after a new session.
    app.set_busy(ui.busy || ui.setup_in_flight);
    app.set_lock_error(ui.lock_error.as_deref().unwrap_or_default().into());
    app.set_setup_error(ui.setup_error.as_deref().unwrap_or_default().into());
    app.set_toast(ui.toast.as_deref().unwrap_or_default().into());
}
