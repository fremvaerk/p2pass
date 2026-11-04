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

use std::sync::{Arc, Mutex};

use p2pass_net_iroh::IrohTransport;
use slint::ComponentHandle;

use crate::AppWindow;
use crate::controller::{AppController, UiState};
use crate::runtime::Rt;

type Ctl = AppController<IrohTransport>;

/// Connects `ctl` to `app`, on the UI thread before `app.run()`:
///
/// - the change hook: after each applied completion and each core event, `render`;
/// - the event pump (`AppController::forward_events`): `core.events()` to `handle_event` on the
///   UI thread, then, without the guard, `run_followups`;
/// - the state that events sent before the subscription announced (`LanBlocked`,
///   `SyncStatus`) is read again: the followups of the current page;
/// - the Slint callbacks, one controller method each (Tasks 4–12 add them here).
///
/// The pump and the hook hold weak references: the caller keeps `ctl` while the window runs.
pub fn install(app: &AppWindow, ctl: Arc<Mutex<Ctl>>, rt: &Rt) {
    let rt = rt.handle();
    {
        let app = app.as_weak();
        let weak_ctl = Arc::downgrade(&ctl);
        AppController::guard(&ctl).set_on_change(move || {
            // On the UI thread; `upgrade` fails on any other.
            if let (Some(app), Some(ctl)) = (app.upgrade(), weak_ctl.upgrade()) {
                render(&app, &AppController::guard(&ctl).ui);
            }
        });
    }
    AppController::forward_events(&ctl, &rt);
    let followups = AppController::guard(&ctl).page_followups();
    AppController::run_followups(&ctl, &rt, followups);
    render(app, &AppController::guard(&ctl).ui);
}

/// Maps `ui` to the properties and models of `app`. The window of Task 3 has none: Task 4 adds
/// the page, `busy` and the lock-screen state, Task 5 the lists, and so on.
fn render(_app: &AppWindow, _ui: &UiState) {}
