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

pub mod connect;
mod scan;
mod tile;
mod tray;

pub use connect::{install_connect_callbacks, render_pairing};
pub use scan::{FramePoster, install_scan_callbacks, render_preview, show_frame};

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError, Weak};
use std::time::Instant;

use p2pass_net_iroh::IrohTransport;
use slint::{ComponentHandle, DataTransfer, Model, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::controller::{
    AppController, Banner, BannerAction, CONFIRM_LINE, CardForm, DetailVm, EditForm, EntryRow,
    FieldRow, FieldValueForm, FileTarget, FolderChoice, Followup, GeneralVm, GeneratorOptions,
    IDLE_CHECK, IdentityForm, InviteVm, JoinConfirmVm, JoinVm, KindForm,
    LOCAL_NETWORK_SETTINGS_URL, LoginForm, MainVm, NEW_ITEM_KINDS, NoticeVm, Page, PasskeyForm,
    RowKey, SYNC_MINUTE, SecretFieldForm, SettingsSection, SettingsVm, SidebarRow, SshKeyForm,
    SyncDetailsVm, TotpVm, unix_now, unix_now_ms,
};
use crate::core_api::{EntryId, JoinRequestId, Kind, Transport, VaultId};
use crate::runtime::{Rt, RtHandle};
use crate::{
    AppWindow, BannerItem, ChoiceItem, DetailState, EditState, EntryItem, FieldItem, GeneratorItem,
    InviteState, JoinConfirmState, JoinState, MainState, Page as UiPage, SecretEditState,
    SecretFieldItem, Session, SettingsRow, SettingsState, SidebarItem, StatusItem,
    SyncDetailsState, SyncDeviceRow,
};

type Ctl = AppController<IrohTransport>;

/// What `install` starts that lives as long as the window: the 15 s idle check (R121) and the
/// minute tick of the saved sync times (sync details design §6). Keep it until the event loop
/// ends; dropping it stops both.
#[must_use = "dropping it stops the idle check and the minute tick"]
pub struct Installed {
    _idle: slint::Timer,
    _sync_minute: slint::Timer,
}

/// Connects `ctl` to `app`, on the UI thread before `app.run()`:
///
/// - the change hook: after each applied completion and each core event, `render`;
/// - the event pump (`AppController::forward_events`): `core.events()` to `handle_event` on the
///   UI thread, then, without the guard, `run_followups`;
/// - the state that events sent before the subscription announced (`LanBlocked`,
///   `SyncStatus`) is read again: the followups of the current page;
/// - the Slint callbacks, one controller method each (Tasks 5–12 add theirs here);
/// - Task 11: the 15 s idle check (`on_idle_tick` with `platform::idle::system_idle_secs`, R121,
///   R130) and the will-sleep observer (`on_system_sleep`, R122), both on the UI thread;
/// - Task 12: the first read of the Touch ID status, and the activation observer
///   (`on_app_activated`, R145), whose work is posted to the event loop;
/// - the menu bar icon, the window's close button and the window that opens again on an
///   activation while the close button has it hidden (`tray.rs`);
/// - sync details design §6: the 60 s minute tick of the saved sync times
///   (`sync_minute_tick`), on the UI thread; its merge and save run on the blocking pool.
///
/// The pump, the hook, the callbacks, the timers and the observers hold weak references: the
/// caller keeps `ctl` while the window runs, and the returned [`Installed`] too.
pub fn install(app: &AppWindow, ctl: Arc<Mutex<Ctl>>, rt: &Rt) -> Installed {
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
    // R91: a join request while the app is not active brings it forward (AppKit, here in the
    // platform layer; the controller only signals).
    AppController::guard(&ctl).set_on_attention(crate::platform::attention::bring_forward);
    // Task 10 (R107): the camera of "Scan QR".
    let camera = scan::AppCamera::new(app, &ctl, &rt);
    AppController::guard(&ctl).set_camera(Arc::new(camera));
    AppController::forward_events(&ctl, &rt);
    let mut followups = AppController::guard(&ctl).page_followups();
    // Task 12: the lock screen shows "Unlock with Touch ID" from it.
    followups.push(Followup::TouchIdStatus);
    AppController::run_followups(&ctl, &rt, followups);
    install_callbacks(app, &ctl, &rt);
    render(app, &AppController::guard(&ctl));
    // R122: one observer for the app's life.
    crate::platform::sleep::on_will_sleep(sleep_hook(app, &ctl));
    // R145: one observer for the app's life; the launch is an activation too. It also opens the
    // window that the close button hid (`tray.rs`), after the will-become-active observer has put
    // the Dock icon back.
    crate::platform::activation::on_will_become_active(tray::will_become_active);
    crate::platform::activation::on_did_become_active(activation_hook(app, &ctl, &rt));
    // The close button, and the menu bar icon (`tray.rs`).
    tray::install_close_handler(app, &ctl);
    tray::install_status_item(app, &ctl, &rt);
    // R121: the idle check, for the app's life. It decides at once (the cached minutes); a lock
    // renders through the change hook.
    let idle = slint::Timer::default();
    idle.start(slint::TimerMode::Repeated, IDLE_CHECK, {
        let ctl = Arc::downgrade(&ctl);
        move || {
            if let Some(ctl) = ctl.upgrade() {
                let idle_secs = crate::platform::idle::system_idle_secs();
                AppController::on_idle_tick(&ctl, idle_secs);
            }
        }
    });
    // Sync details design §6: the minute tick of the saved sync times, for the app's life (also
    // while locked: sync runs then too).
    let sync_minute = slint::Timer::default();
    sync_minute.start(slint::TimerMode::Repeated, SYNC_MINUTE, {
        let ctl = Arc::downgrade(&ctl);
        move || {
            if let Some(ctl) = ctl.upgrade() {
                AppController::sync_minute_tick(&ctl, &rt);
            }
        }
    });
    Installed {
        _idle: idle,
        _sync_minute: sync_minute,
    }
}

/// The will-sleep observer's action (R122, R128, R135): `on_system_sleep` (⌘L), then a render.
/// AppKit posts the notification on the main thread (the UI thread) and the observer has no
/// queue, so the lock runs at once, before the Mac sleeps. Only when the hook runs on another
/// thread, or the controller's guard is held further up this thread's stack (a nested run loop),
/// does it post the lock to the event loop (`invoke_from_event_loop`). Public for the snapshot
/// harness, which calls it as AppKit would.
pub fn sleep_hook<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
) -> impl Fn() + Send + Sync + 'static {
    let app = app.as_weak();
    let ctl = Arc::downgrade(ctl);
    move || {
        if objc2::MainThreadMarker::new().is_some()
            && let (Some(window), Some(controller)) = (app.upgrade(), ctl.upgrade())
            && sleep_lock_now(&window, &controller)
        {
            return;
        }
        let ctl = Weak::clone(&ctl);
        let _ = app.upgrade_in_event_loop(move |app| {
            if let Some(ctl) = ctl.upgrade() {
                let mut c = AppController::guard(&ctl);
                c.on_system_sleep();
                render(&app, &c);
            }
        });
    }
}

/// The activation observer's action (R145): it takes the ticket of this activation (the hide
/// generation, `tray.rs`) when the notification comes, and posts [`app_activated`] to the event
/// loop. Posted, not run in the observer: nothing needs it before the event loop runs again.
fn activation_hook<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) -> impl Fn() + Send + Sync + 'static {
    let app = app.as_weak();
    let ctl = Arc::downgrade(ctl);
    let rt = rt.clone();
    move || {
        let (ctl, rt) = (Weak::clone(&ctl), rt.clone());
        let ticket = tray::activation_ticket();
        let _ = app.upgrade_in_event_loop(move |app| {
            if let Some(ctl) = ctl.upgrade() {
                app_activated(&app, &ctl, &rt, ticket);
            }
        });
    }
}

/// The posted half of an activation (R145), on the event loop: the window opens if the close
/// button hid it and has not hidden it again since the activation (`ticket`: a start of p2pass
/// while it runs in the menu bar; a late half does not reopen a window that was closed after it;
/// the show runs the idle check first); else the idle check runs here, so every activation (⌘Tab,
/// a click on a covered window, the Dock) checks the idle time. Then `on_app_activated`, its
/// followups (the guard dropped) and a render. Public for the snapshot harness, which calls it as
/// the event loop would (with no ticket: no show).
pub fn app_activated<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
    ticket: Option<u64>,
) {
    if !tray::show_if_hidden(app, ctl, ticket) {
        let idle_secs = crate::platform::idle::system_idle_secs();
        AppController::on_idle_tick(ctl, idle_secs);
    }
    let followups = AppController::guard(ctl).on_app_activated();
    AppController::run_followups(ctl, rt, followups);
    render(app, &AppController::guard(ctl));
}

/// The explicit lock: the app menu's Lock (⌘L), the toolbar's Lock button and the menu bar icon's
/// Lock all call it. `lock()` decides on the core state (R28). No core work beyond `core.lock()`,
/// so no followups. Public for the tests.
pub fn menu_lock<T: Transport>(ctl: &Mutex<AppController<T>>) {
    AppController::guard(ctl).lock();
}

/// `on_system_sleep` now, and a render; false when the guard is held further up this thread (a
/// `try_lock`: the std `Mutex` is not reentrant), and nothing ran.
fn sleep_lock_now<T: Transport>(app: &AppWindow, ctl: &Mutex<AppController<T>>) -> bool {
    let mut c = match ctl.try_lock() {
        Ok(c) => c,
        Err(TryLockError::Poisoned(c)) => c.into_inner(),
        Err(TryLockError::WouldBlock) => return false,
    };
    c.on_system_sleep();
    render(app, &c);
    true
}

/// The Slint callbacks of Tasks 4 and 5. Each calls its controller method without holding the
/// guard (the method takes it), then renders. A password is copied out of the Slint string into
/// a `Zeroizing<String>` at once; the `SharedString` itself belongs to Slint and is not wiped.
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
    app.on_lock({
        let link = link.clone();
        move || link.call(|ctl, _| menu_lock(ctl))
    });
    // Task 12: "Unlock with Touch ID".
    app.on_unlock_touch_id({
        let link = link.clone();
        move || link.call(AppController::unlock_touch_id)
    });
    install_main_callbacks(app, &link);
    install_folder_callbacks(app, &link);
    install_move_callbacks(app, ctl, rt);
    install_drop_callbacks(app, ctl, rt);
    install_detail_callbacks(app, &link);
    install_edit_callbacks(app, &link);
    install_secret_callbacks(app, &link);
    install_file_callbacks(app, ctl, rt);
    install_pairing_callbacks(app, &link);
    install_scan_callbacks(app, ctl, rt);
    install_join_confirm_callbacks(app, ctl, rt);
    // Browser extension design 2026-11-19 §8: the pairing dialog of a browser.
    install_connect_callbacks(app, ctl, rt);
}

/// The callbacks of Task 9: the entry points of the sidebar (R87), the invite and join sheets, and
/// Settings (the join-confirm dialog and the no-ack message: `install_join_confirm_callbacks`);
/// sync details design §5: the vault row's "Sync details…" and its sheet. A key that does not
/// parse does nothing. The code typed into the join field goes into a
/// `Zeroizing<String>` at once.
fn install_pairing_callbacks(app: &AppWindow, link: &Link) {
    let main = app.global::<MainState>();
    main.on_open_join({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).open_join())
    });
    main.on_invite_device({
        let link = link.clone();
        move |token| {
            if let Some(RowKey::Vault(vault)) = RowKey::parse(&token) {
                link.call(|ctl, rt| AppController::open_invite(ctl, rt, vault));
            }
        }
    });
    main.on_leave_vault({
        let link = link.clone();
        move |token| {
            if let Some(RowKey::Vault(vault)) = RowKey::parse(&token) {
                link.call(|ctl, _| AppController::guard(ctl).leave_vault_prompt(vault));
            }
        }
    });
    main.on_sync_details({
        let link = link.clone();
        move |token| {
            if let Some(RowKey::Vault(vault)) = RowKey::parse(&token) {
                link.call(|ctl, rt| AppController::open_sync_details(ctl, rt, vault));
            }
        }
    });
    app.global::<SyncDetailsState>().on_close({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).close_sync_details())
    });
    main.on_open_settings({
        let link = link.clone();
        move || link.call(AppController::open_settings)
    });

    let invite = app.global::<InviteState>();
    invite.on_close({
        let link = link.clone();
        move || link.call(AppController::close_invite)
    });
    invite.on_copy({
        let link = link.clone();
        move || link.change(AppController::copy_invite)
    });
    // Every second while the countdown runs: only the sheet is written (R88).
    invite.on_tick({
        let link = link.clone();
        move || {
            let (Some(app), Some(ctl)) = (link.app.upgrade(), link.ctl.upgrade()) else {
                return;
            };
            let now = unix_now_ms();
            AppController::invite_tick(&ctl, &link.rt, now);
            let c = AppController::guard(&ctl);
            // With the guard held, as `render`: no property of `InviteState` has a `changed`
            // handler that calls Rust (Task 3 m7).
            let vm = c.invite_vm(now).filter(|_| c.ui.page == Page::Main);
            render_invite(&app, vm.as_ref());
        }
    });

    let join = app.global::<JoinState>();
    // Each edit: the controller's copy of the field, then only the sheet renders.
    join.on_code_edited({
        let link = link.clone();
        move |text| {
            let (Some(app), Some(ctl)) = (link.app.upgrade(), link.ctl.upgrade()) else {
                return;
            };
            let mut c = AppController::guard(&ctl);
            c.set_join_code(secret(&text));
            render_join(
                &app,
                c.join_vm().filter(|_| c.ui.page == Page::Main).as_ref(),
            );
        }
    });
    join.on_join({
        let link = link.clone();
        move |text| link.call(|ctl, rt| AppController::join_with_code(ctl, rt, secret(&text)))
    });
    join.on_continue_relayed({
        let link = link.clone();
        move || link.call(AppController::continue_relayed)
    });
    join.on_cancel_relay({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).cancel_relay())
    });
    join.on_cancel({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).cancel_join())
    });

    let settings = app.global::<SettingsState>();
    settings.on_close({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).close_settings())
    });
    // Task 11: the section list, the auto-lock picker (the minutes in the choice's key; a key that
    // does not parse does nothing) and "Change password" (the three fields' texts go into
    // `Zeroizing<String>`s at once).
    // Connected apps reads its browsers when it opens (`connect.rs` has its callbacks).
    settings.on_select_section({
        let link = link.clone();
        move |index| {
            if let Ok(index) = usize::try_from(index) {
                link.change(|c| c.select_settings_section(index));
            }
        }
    });
    settings.on_pick_auto_lock({
        let link = link.clone();
        move |key| {
            if let Ok(minutes) = key.parse::<u32>() {
                link.call(|ctl, rt| AppController::set_auto_lock(ctl, rt, minutes));
            }
        }
    });
    // Task 12 (R146): the value the Touch ID switch asks for.
    settings.on_set_touch_id({
        let link = link.clone();
        move |on| link.call(|ctl, rt| AppController::set_touch_id(ctl, rt, on))
    });
    // The value the "Keep running in the menu bar…" switch asks for (`controller/window.rs`).
    settings.on_set_keep_running({
        let link = link.clone();
        move |on| link.call(|ctl, rt| AppController::set_keep_running(ctl, rt, on))
    });
    settings.on_change_password({
        let link = link.clone();
        move |old, new, confirm| {
            link.call(|ctl, rt| {
                AppController::change_password(
                    ctl,
                    rt,
                    secret(&old),
                    secret(&new),
                    secret(&confirm),
                );
            });
        }
    });
}

/// The callbacks of the folders and of "Move to vault…" (Task 8): the row actions of the sidebar
/// (each gets the row's key) and the two sheets. A key that does not parse, or a row of another
/// kind, does nothing.
fn install_folder_callbacks(app: &AppWindow, link: &Link) {
    let main = app.global::<MainState>();
    main.on_new_folder({
        let link = link.clone();
        move |token| {
            if let Some(RowKey::Vault(vault)) = RowKey::parse(&token) {
                link.call(|ctl, _| AppController::guard(ctl).open_new_folder(vault));
            }
        }
    });
    main.on_rename_folder({
        let link = link.clone();
        move |token| {
            if let Some(RowKey::Folder(vault, folder)) = RowKey::parse(&token) {
                link.call(|ctl, _| AppController::guard(ctl).open_rename_folder(vault, folder));
            }
        }
    });
    main.on_delete_folder({
        let link = link.clone();
        move |token| {
            if let Some(RowKey::Folder(vault, folder)) = RowKey::parse(&token) {
                link.call(|ctl, _| AppController::guard(ctl).delete_folder(vault, folder));
            }
        }
    });
    main.on_save_folder({
        let link = link.clone();
        move |name| {
            link.call(|ctl, rt| AppController::save_folder(ctl, rt, name.as_str().to_owned()));
        }
    });
    main.on_cancel_folder({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).cancel_folder_sheet())
    });
}

/// The callbacks of "Move to vault…" (Task 8, R72): the detail's button (the picker of the item
/// that the detail shows), a target of the picker, and its Cancel or Escape. Generic over the
/// transport, so the snapshot harness installs these same handlers on its controller (R86).
pub fn install_move_callbacks<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    app.global::<DetailState>().on_move_to_vault({
        let link = link.clone();
        move || {
            link.call(|ctl, _| {
                let mut c = AppController::guard(ctl);
                if let Some((vault, entry)) = c.ui.detail.as_ref().map(|d| (d.vault, d.entry)) {
                    c.move_to_vault_prompt(vault, entry);
                }
            });
        }
    });
    let main = app.global::<MainState>();
    main.on_move_target_chosen({
        let link = link.clone();
        move |key| {
            if let Ok(target) = VaultId::from_hex(&key) {
                link.call(|ctl, _| AppController::guard(ctl).move_to_vault_confirm(target));
            }
        }
    });
    main.on_cancel_move(move || link.call(|ctl, _| AppController::guard(ctl).cancel_move()));
}

/// The callbacks of the join-confirm dialog and the no-ack message (R90, R95, R98): Allow and
/// Decline of the request the dialog shows (its id; one that does not parse does nothing), OK of
/// the message, and the refresh of the dialog while Allow waits. Generic over the transport, so
/// the snapshot harness installs these same handlers on its controller (R101).
pub fn install_join_confirm_callbacks<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    let confirm = app.global::<JoinConfirmState>();
    confirm.on_allow({
        let link = link.clone();
        move |request| {
            if let Ok(n) = request.parse::<u64>() {
                link.call(|ctl, rt| AppController::allow_join(ctl, rt, JoinRequestId(n)));
            }
        }
    });
    confirm.on_decline({
        let link = link.clone();
        move |request| {
            if let Ok(n) = request.parse::<u64>() {
                link.call(|ctl, rt| AppController::decline_join(ctl, rt, JoinRequestId(n)));
            }
        }
    });
    confirm.on_dismiss_notice({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).dismiss_notice())
    });
    // R98: while Allow waits, only the dialog is written again.
    confirm.on_refresh({
        let link = link.clone();
        move || {
            let (Some(app), Some(ctl)) = (link.app.upgrade(), link.ctl.upgrade()) else {
                return;
            };
            let c = AppController::guard(&ctl);
            let main = c.ui.page == Page::Main;
            render_join_confirm(
                &app,
                c.join_confirm_vm().filter(|_| main).as_ref(),
                c.notice_vm().as_ref(),
            );
        }
    });
}

/// R71: the drag and drop of list rows onto the sidebar: the payload of a row (`entry-drag-data`,
/// its key), and the check and the drop of a payload on a sidebar row (`can-drop-entry`,
/// `drop-entry`). The payload must be exactly a row key ([`parse_drag_data`]) and the row a folder
/// or "No folder" row of the item's vault (`AppController::drop_folder`); anything else is no
/// drop. `can-drop-entry` runs at each pointer move over a row: it reads the controller and
/// renders nothing. Generic over the transport, so the snapshot harness installs these same
/// handlers on its controller.
pub fn install_drop_callbacks<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) {
    let main = app.global::<MainState>();
    main.on_entry_drag_data(|key| drag_data(&key));
    main.on_can_drop_entry({
        let ctl = Arc::downgrade(ctl);
        move |data, row| {
            ctl.upgrade()
                .is_some_and(|ctl| drop_target(&AppController::guard(&ctl), &data, &row).is_some())
        }
    });
    main.on_drop_entry({
        let (ctl, app, rt) = (Arc::downgrade(ctl), app.as_weak(), rt.clone());
        move |data, row| {
            let Some(ctl) = ctl.upgrade() else {
                return;
            };
            let Some((vault, entry, folder)) =
                drop_target(&AppController::guard(&ctl), &data, &row)
            else {
                return;
            };
            AppController::set_entry_folder(&ctl, &rt, vault, entry, folder);
            if let Some(app) = app.upgrade() {
                render(&app, &AppController::guard(&ctl));
            }
        }
    });
}

/// What a drop of `data` on the sidebar row `row` (its key) does: the item, and the folder it goes
/// into (`None`: "No folder").
fn drop_target<T: Transport>(
    c: &AppController<T>,
    data: &DataTransfer,
    row: &str,
) -> Option<(VaultId, EntryId, Option<EntryId>)> {
    let (vault, entry) = parse_drag_data(data)?;
    let folder = c.drop_folder(vault, entry, RowKey::parse(row)?)?;
    Some((vault, entry, folder))
}

/// The drag payload of the list row with key `key`: the key itself; an empty payload (no drag
/// starts) for a key that is not one.
fn drag_data(key: &str) -> DataTransfer {
    match parse_entry_key(key) {
        Some((vault, entry)) if key.as_bytes() == key_bytes(&vault, &entry) => {
            DataTransfer::from(SharedString::from(key))
        }
        _ => DataTransfer::default(),
    }
}

/// The callbacks of the main window (`MainState`, Task 5).
fn install_main_callbacks(app: &AppWindow, link: &Link) {
    let main = app.global::<MainState>();
    main.on_select_row({
        let link = link.clone();
        move |token| {
            // A token that does not parse (none is rendered) does nothing.
            if let Some(key) = RowKey::parse(&token) {
                link.call(|ctl, rt| AppController::select_row(ctl, rt, key));
            }
        }
    });
    main.on_search_edited({
        let link = link.clone();
        move |query| {
            link.call(|ctl, rt| AppController::set_query(ctl, rt, query.as_str().to_owned()));
        }
    });
    main.on_open_create_vault({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).open_create_vault())
    });
    main.on_cancel_create_vault({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).cancel_create_vault())
    });
    main.on_create_vault({
        let link = link.clone();
        move |name| {
            link.call(|ctl, rt| AppController::create_vault(ctl, rt, name.as_str().to_owned()));
        }
    });
    main.on_set_allow_relay({
        let link = link.clone();
        move |allow| link.call(|ctl, rt| AppController::set_allow_relay(ctl, rt, allow))
    });
    main.on_dismiss_toast({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).dismiss_toast())
    });
    // The banner buttons open a URL here, in the platform layer: no controller call.
    main.on_banner_action(|id| {
        if id == ACTION_LOCAL_NETWORK && !crate::platform::open_url(LOCAL_NETWORK_SETTINGS_URL) {
            eprintln!("p2pass-desktop: could not open {LOCAL_NETWORK_SETTINGS_URL}");
        }
    });
    // Task 6.
    main.on_select_entry({
        let link = link.clone();
        move |key| {
            // A key that does not parse (none is rendered) does nothing.
            if let Some((vault, entry)) = parse_entry_key(&key) {
                link.call(|ctl, rt| AppController::select_entry(ctl, rt, vault, entry));
            }
        }
    });
    main.on_new_entry({
        let link = link.clone();
        // The key of a choice of the menu: `Kind::as_u8()`.
        move |key| {
            if let Some(kind) = key.parse::<u8>().ok().and_then(Kind::from_u8) {
                link.call(|ctl, rt| {
                    let followups = AppController::guard(ctl).new_entry(kind);
                    AppController::run_followups(ctl, rt, followups);
                });
            }
        }
    });
    main.on_confirm_accepted({
        let link = link.clone();
        move || link.call(AppController::confirm_modal)
    });
    main.on_confirm_dismissed({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).dismiss_modal())
    });
}

/// The callbacks of the detail pane (`DetailState`, Task 6).
fn install_detail_callbacks(app: &AppWindow, link: &Link) {
    let detail = app.global::<DetailState>();
    detail.on_reveal({
        let link = link.clone();
        move |field| link.call(|ctl, rt| AppController::reveal(ctl, rt, &field))
    });
    detail.on_hide({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).hide())
    });
    detail.on_copy({
        let link = link.clone();
        move |field| link.call(|ctl, rt| AppController::copy(ctl, rt, &field))
    });
    detail.on_edit({
        let link = link.clone();
        move || link.call(AppController::edit_entry)
    });
    detail.on_delete({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).delete_entry())
    });
    detail.on_dismiss_lost_version({
        let link = link.clone();
        move || link.call(AppController::dismiss_lost_version)
    });
    // Every second while a one-time code shows: only the code is written, not the window (a
    // full render compares every list row).
    detail.on_totp_tick({
        let link = link.clone();
        move || {
            if let (Some(app), Some(ctl)) = (link.app.upgrade(), link.ctl.upgrade()) {
                let c = AppController::guard(&ctl);
                let totp = (c.ui.page == Page::Main)
                    .then(|| c.totp_vm(unix_now()))
                    .flatten();
                // With the guard held, as `render`: safe only while `totp-code`, `totp-left` and
                // `totp-running` have no `changed` handler that calls Rust (Task 3 m7); such a
                // handler would take the guard again and deadlock.
                render_totp(&app, totp.as_ref());
            }
        }
    });
}

/// The callbacks of the edit form (`EditState`, Task 6). Save reads the fields out of the window
/// (the typing stays there until then); a concealed one goes into a `Zeroizing<String>` at once.
fn install_edit_callbacks(app: &AppWindow, link: &Link) {
    let edit = app.global::<EditState>();
    edit.on_save({
        let link = link.clone();
        move || {
            let Some(app) = link.app.upgrade() else {
                return;
            };
            link.call(|ctl, rt| {
                let kind = AppController::guard(ctl)
                    .ui
                    .edit
                    .as_ref()
                    .map(|f| f.kind.kind());
                match kind {
                    // R79: the controller holds a Secret form; nothing comes from the window.
                    Some(Kind::Secret) => AppController::save_secret(ctl, rt),
                    Some(kind) => {
                        if let Some(form) = read_form(&app.global::<EditState>(), kind) {
                            AppController::save_edit(ctl, rt, form);
                        }
                    }
                    None => {}
                }
            });
        }
    });
    edit.on_cancel({
        let link = link.clone();
        move || link.call(AppController::cancel_edit)
    });
    edit.on_open_generator({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).open_generator())
    });
    edit.on_close_generator({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).close_generator())
    });
    edit.on_generate({
        let link = link.clone();
        move |item| {
            link.call(|ctl, _| AppController::guard(ctl).generate(generator_options(&item)));
        }
    });
    // Task 8 (R70): a pick of the Folder picker goes to the controller at once. An empty key is
    // "No folder"; a key that does not parse does nothing.
    edit.on_pick_folder({
        let link = link.clone();
        move |key| {
            let folder = match key.as_str() {
                "" => None,
                hex => match EntryId::from_hex(hex) {
                    Ok(folder) => Some(folder),
                    Err(_) => return,
                },
            };
            link.change(|c| c.set_form_folder(folder));
        }
    });
}

/// The callbacks of the Secret form (`SecretEditState`, Task 7). The form lives in the controller
/// (`controller/secret.rs`), so each edit goes there at once; the typing renders only the form
/// (`Link::change_form`). The open panel (`rfd`, modal, on the UI thread) shows with no guard
/// held, after the field's target is taken (R62): its bytes land only in that field
/// (`install_file_callbacks`).
fn install_secret_callbacks(app: &AppWindow, link: &Link) {
    let state = app.global::<SecretEditState>();
    let index = |i: i32| usize::try_from(i).ok();
    state.on_title_edited({
        let link = link.clone();
        move |title| link.change_form(|c| c.secret_set_title(title.as_str().to_owned()))
    });
    state.on_notes_edited({
        let link = link.clone();
        move |notes| link.change_form(|c| c.secret_set_notes(notes.as_str().to_owned()))
    });
    state.on_rename_field({
        let link = link.clone();
        move |i, name| {
            if let Some(i) = index(i) {
                link.change_form(|c| c.secret_rename_field(i, name.as_str().to_owned()));
            }
        }
    });
    state.on_set_text({
        let link = link.clone();
        // A concealed text goes into a `Zeroizing<String>` at once.
        move |i, text| {
            if let Some(i) = index(i) {
                link.change_form(|c| c.secret_set_text(i, secret(&text)));
            }
        }
    });
    state.on_move_field({
        let link = link.clone();
        move |from, to| {
            if let (Some(from), Some(to)) = (index(from), index(to)) {
                link.change(|c| c.secret_move_field(from, to));
            }
        }
    });
    state.on_remove_field({
        let link = link.clone();
        move |i| {
            if let Some(i) = index(i) {
                link.change(|c| c.secret_remove_field(i));
            }
        }
    });
    state.on_toggle_concealed({
        let link = link.clone();
        move |i| {
            if let Some(i) = index(i) {
                link.change(|c| c.secret_toggle_concealed(i));
            }
        }
    });
    state.on_toggle_confirm({
        let link = link.clone();
        move || link.change(AppController::secret_toggle_confirm)
    });
}

/// The callbacks that open a modal panel (`rfd`, on the UI thread, with no guard held): "Save to
/// file" of the detail, and "Add file field…" and "Load from file…" of a Secret form (Task 7).
/// Each runs the idle check first: a due lock opens no panel (its modal loop holds the checks
/// back). Public and generic for the snapshot harness, which installs them on a real controller.
pub fn install_file_callbacks<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    // The save panel first; the controller gets the path (R62). The field's name is the file
    // name it proposes.
    app.global::<DetailState>().on_save_file({
        let link = link.clone();
        move |field, label| {
            // A due lock opens no panel (its modal loop holds the checks back).
            if link.idle_check_locks() {
                return;
            }
            let chosen = save_panel(label.as_str());
            link.modal_panel_closed();
            let Some(path) = chosen else {
                return;
            };
            link.call(|ctl, rt| AppController::secret_save_file(ctl, rt, &field, path));
        }
    });
    let state = app.global::<SecretEditState>();
    // "Add file field…": the field first, then the panel for it (the new field is the last); a
    // cancelled panel removes the field again (R80).
    state.on_add_field({
        let link = link.clone();
        move |bytes| {
            link.change(|c| c.secret_add_field(bytes));
            if bytes {
                link.load_file(
                    |c| {
                        let count = match c.ui.edit.as_ref().map(|f| &f.kind) {
                            Some(KindForm::Secret(form)) => form.fields.len(),
                            _ => 0,
                        };
                        c.file_target(count.checked_sub(1)?)
                    },
                    AppController::secret_cancel_added_field,
                );
            }
        }
    });
    state.on_load_file(move |i| {
        if let Ok(i) = usize::try_from(i) {
            link.load_file(|c| c.file_target(i), |_, _| Vec::new());
        }
    });
}

/// The openings of a modal panel in a test build (`panels_opened`).
#[cfg(feature = "test-seams")]
static PANELS_OPENED: AtomicU64 = AtomicU64::new(0);

/// The modal panels that this test build has opened: a test build (the `test-seams` feature,
/// R183) opens no real panel; each opening counts here and chooses nothing.
#[cfg(feature = "test-seams")]
pub fn panels_opened() -> u64 {
    PANELS_OPENED.load(Ordering::SeqCst)
}

/// The save panel (modal), with the file name `name` proposed: the path chosen, or none. A test
/// build opens none (`panels_opened`).
fn save_panel(name: &str) -> Option<PathBuf> {
    #[cfg(feature = "test-seams")]
    {
        let _ = name;
        PANELS_OPENED.fetch_add(1, Ordering::SeqCst);
        None
    }
    #[cfg(not(feature = "test-seams"))]
    rfd::FileDialog::new().set_file_name(name).save_file()
}

/// The open panel (modal): the file chosen, or none. A test build opens none (`panels_opened`).
fn open_panel() -> Option<PathBuf> {
    #[cfg(feature = "test-seams")]
    {
        PANELS_OPENED.fetch_add(1, Ordering::SeqCst);
        None
    }
    #[cfg(not(feature = "test-seams"))]
    rfd::FileDialog::new().pick_file()
}

/// R71: the item of a drag payload. Only the exact key of a list row counts, `<vault hex>:<entry
/// hex>` in lowercase as `entry_key` writes it; any other payload (another text, uppercase hex, an
/// image, files from another app) is none. Public for the tests.
pub fn parse_drag_data(data: &DataTransfer) -> Option<(VaultId, EntryId)> {
    let text = data.plain_text().ok()?;
    let (vault, entry) = parse_entry_key(&text)?;
    (text.as_bytes() == key_bytes(&vault, &entry)).then_some((vault, entry))
}

/// A list row's key back: `<vault hex>:<entry hex>` (`entry_key`).
fn parse_entry_key(key: &str) -> Option<(VaultId, EntryId)> {
    let (vault, entry) = key.split_once(':')?;
    Some((
        VaultId::from_hex(vault).ok()?,
        EntryId::from_hex(entry).ok()?,
    ))
}

/// The `action-id` of the "Open System Settings" button of the LAN banner.
const ACTION_LOCAL_NETWORK: &str = "local-network-settings";

/// What a Slint callback holds: weak references to the window and the controller. Generic over
/// the transport for the handlers that the snapshot harness installs too (`install_move_callbacks`).
struct Link<T: Transport = IrohTransport> {
    app: slint::Weak<AppWindow>,
    ctl: Weak<Mutex<AppController<T>>>,
    rt: RtHandle,
}

impl<T: Transport> Clone for Link<T> {
    fn clone(&self) -> Self {
        Link {
            app: self.app.clone(),
            ctl: Weak::clone(&self.ctl),
            rt: self.rt.clone(),
        }
    }
}

impl<T: Transport> Link<T> {
    /// Runs `f` on the controller, then renders. Does nothing once the controller is gone.
    fn call(&self, f: impl FnOnce(&Arc<Mutex<AppController<T>>>, &RtHandle)) {
        let Some(ctl) = self.ctl.upgrade() else {
            return;
        };
        f(&ctl, &self.rt);
        if let Some(app) = self.app.upgrade() {
            render(&app, &AppController::guard(&ctl));
        }
    }

    /// A `&mut self` change of the controller and its followups (the guard dropped), then a
    /// render.
    fn change(&self, f: impl FnOnce(&mut AppController<T>) -> Vec<Followup>) {
        self.call(|ctl, rt| {
            let followups = f(&mut AppController::guard(ctl));
            AppController::run_followups(ctl, rt, followups);
        });
    }

    /// `change` for the typing in a Secret form: only the form renders (`render_form`). A key
    /// changes nothing else, and a full render compares every list row (R51).
    fn change_form(&self, f: impl FnOnce(&mut AppController<T>) -> Vec<Followup>) {
        let Some(ctl) = self.ctl.upgrade() else {
            return;
        };
        let followups = f(&mut AppController::guard(&ctl));
        AppController::run_followups(&ctl, &self.rt, followups);
        if let Some(app) = self.app.upgrade() {
            render_form(&app, &AppController::guard(&ctl));
        }
    }

    /// The idle check before a modal panel (open, save) opens: true when it locked (then no panel
    /// opens; the check rendered the lock screen).
    fn idle_check_locks(&self) -> bool {
        self.ctl.upgrade().is_some_and(|ctl| {
            let idle_secs = crate::platform::idle::system_idle_secs();
            AppController::on_idle_tick(&ctl, idle_secs)
        })
    }

    /// A modal panel (open, save) has closed: no idle check ran while it was open, and the user was
    /// working in it, so the idle check's record starts again now (`modal_panel_closed`).
    fn modal_panel_closed(&self) {
        if let Some(ctl) = self.ctl.upgrade() {
            let idle_secs = crate::platform::idle::system_idle_secs();
            AppController::guard(&ctl).modal_panel_closed(idle_secs);
        }
    }

    /// "Load from file…": the field's target now (`target`), then the open panel; with a file
    /// chosen, the load (R62); with none, `cancelled`. Nothing without a target.
    fn load_file(
        &self,
        target: impl FnOnce(&mut AppController<T>) -> Option<FileTarget>,
        cancelled: impl FnOnce(&mut AppController<T>, FileTarget) -> Vec<Followup>,
    ) {
        // A due lock opens no panel (its modal loop holds the checks back).
        if self.idle_check_locks() {
            return;
        }
        let Some(ctl) = self.ctl.upgrade() else {
            return;
        };
        let Some(target) = target(&mut AppController::guard(&ctl)) else {
            return;
        };
        let chosen = open_panel();
        self.modal_panel_closed();
        match chosen {
            Some(path) => {
                self.call(|ctl, rt| AppController::secret_load_file(ctl, rt, target, path));
            }
            None => self.change(|c| cancelled(c, target)),
        }
    }
}

fn secret(text: &SharedString) -> Zeroizing<String> {
    Zeroizing::new(text.as_str().to_owned())
}

/// The first steps of the quit (main.rs, on the main thread, with the controller's guard): R92,
/// every join request goes (no answer is sent); R56, the clipboard (p2pass's copy, if it is still
/// there); R109, the camera of a scan stops (on a thread of its own: no wait here), and a camera
/// that still starts stops when its start returns (R116); the scan's preview empties now, as no
/// render follows. The App Nap activity of the menu bar icon ends (`tray.rs`). Public for the
/// snapshot harness, which runs the same steps.
pub fn quit_first_steps<T: Transport>(app: Option<&AppWindow>, c: &mut AppController<T>) {
    c.drop_join_confirms();
    c.prepare_quit();
    c.stop_scan();
    tray::end_activity();
    if let Some(app) = app {
        app.global::<JoinState>()
            .set_preview(slint::Image::default());
    }
}

/// Maps the controller's state to the properties and models of `app`: the session, the page,
/// `busy`, the toast and the messages of the lock and onboarding screens (Task 4), and the main
/// window (Task 5, `render_main`). `MainState` is a global: it outlives the main page, so every
/// render writes it, and off the main window it gets the empty view model (R36, spec §7: a lock
/// drops all entry state, also what Slint holds).
///
/// It runs with the controller guard held (Task 3 review m7): it never calls back into the
/// controller, and no property it sets has a `changed` handler that calls a Rust callback (the
/// `PasswordField` handler on `Session.epoch` only clears the field, after this call returns).
pub fn render<T: Transport>(app: &AppWindow, c: &AppController<T>) {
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
    // Task 12: the lock screen's Touch ID button. R152: a lock frees the attempt (its `core.lock()`
    // closes the prompt); an event lag keeps it, busy, until its own end.
    let (touch_id, touch_id_busy) = c.touch_id_button();
    app.set_touch_id(touch_id);
    app.set_touch_id_busy(touch_id_busy);
    app.set_toast(ui.toast.as_deref().unwrap_or_default().into());
    let main = app.global::<MainState>();
    // The search field: an edit set `ui.query` already, so this changes the text only when the
    // controller cleared the query (a sidebar click, a lock). No callback runs on this set.
    main.set_query(ui.query.as_str().into());
    let main_page = ui.page == Page::Main;
    let vm = if main_page {
        c.main_vm(Instant::now())
    } else {
        MainVm::default()
    };
    render_main(app, &vm);
    // R50 (spec §7): off the main window the revealed value, the code and the form go too.
    let revealed = ui
        .revealed
        .as_ref()
        .filter(|(entry, _, _)| main_page && ui.selected_entry == Some(*entry))
        .map(|(_, field, value)| (field.as_str(), value.as_str()));
    render_revealed(app, revealed);
    render_form(app, c);
    // Task 9: off the main window, every sheet and dialog of it empty (R50). The no-ack
    // messages wait for the main window (R95).
    let invite = c.invite_vm(unix_now_ms()).filter(|_| main_page);
    render_invite(app, invite.as_ref());
    render_join(app, c.join_vm().filter(|_| main_page).as_ref());
    render_join_fill(
        app,
        c.ui.join
            .as_ref()
            .filter(|_| main_page)
            .map(|sheet| (sheet.filled, sheet.code.as_str())),
    );
    render_join_confirm(
        app,
        c.join_confirm_vm().filter(|_| main_page).as_ref(),
        c.notice_vm().as_ref(),
    );
    render_settings(app, c.settings_vm().filter(|_| main_page).as_ref());
    // Sync details design §5: the stored text of the sheet's last read (no core call here).
    render_sync_details(app, c.sync_details_vm().filter(|_| main_page).as_ref());
    // Browser extension design 2026-11-19 §8: the pairing dialog of a browser.
    render_pairing(app, c.pairing_vm().filter(|_| main_page).as_ref());
    // The menu bar icon's Lock/Unlock item, only when it changes (an AppKit menu item; nothing
    // calls back here).
    tray::push_lock_item(c.tray_lock_item());
}

/// The invite sheet (R88); `None` empties it, its code and its QR code. The QR code is drawn
/// only when the invite it shows changes (`qr-serial`), never per tick. Public for the snapshot
/// tests, which draw a fixed code at a fixed time.
pub fn render_invite(app: &AppWindow, vm: Option<&InviteVm>) {
    let state = app.global::<InviteState>();
    let code = vm.and_then(|v| v.code);
    // Numbered from 1; 0 is no code.
    let serial = match (vm, code) {
        (Some(v), Some(_)) => (v.serial % 0x7FFF_FFFF) as i32 + 1,
        _ => 0,
    };
    if state.get_qr_serial() != serial {
        state.set_qr(code.map_or_else(slint::Image::default, crate::qr::encode));
        state.set_qr_serial(serial);
    }
    state.set_open(vm.is_some());
    state.set_vault(vm.map_or("", |v| v.vault.as_str()).into());
    state.set_code(code.unwrap_or_default().into());
    state.set_countdown(vm.map_or("", |v| v.countdown.as_str()).into());
    state.set_message(vm.map_or("", |v| v.message.as_str()).into());
    state.set_counting(vm.is_some_and(|v| v.counting));
}

/// The join sheet (R89); `None` empties it. The field itself is the user's: a new session empties
/// it (`TextArea`, R50). Task 10: when no scan shows, the camera's preview empties too (R109,
/// R50: it can show the invite QR code). Public for the snapshot tests.
pub fn render_join(app: &AppWindow, vm: Option<&JoinVm>) {
    let state = app.global::<JoinState>();
    state.set_open(vm.is_some());
    state.set_code_line(vm.map_or("", |v| v.code_line.as_str()).into());
    state.set_status(vm.map_or("", |v| v.status.as_str()).into());
    state.set_error(vm.is_some_and(|v| v.error));
    state.set_busy(vm.is_some_and(|v| v.busy));
    state.set_can_join(vm.is_some_and(|v| v.can_join));
    state.set_done(vm.is_some_and(|v| v.done));
    state.set_joined(vm.map_or("", |v| v.joined.as_str()).into());
    state.set_relay_consent(vm.is_some_and(|v| v.relay_consent));
    let scanning = vm.is_some_and(|v| v.scanning);
    state.set_scanning(scanning);
    state.set_scan_text(vm.map_or("", |v| v.scan_text.as_str()).into());
    if !scanning {
        state.set_preview(slint::Image::default());
    }
}

/// R97: the code that a scan found goes into the join field, once per scan (`JoinSheet::filled`:
/// the sheet writes it into the field when the number changes; a Slint set, so no `edited`).
/// `None`, or a sheet with no scanned code, empties the copy that `JoinState` holds (R50). Public
/// for the snapshot tests.
pub fn render_join_fill(app: &AppWindow, fill: Option<(u64, &str)>) {
    let state = app.global::<JoinState>();
    // Numbered from 1; 0 is no code.
    let (serial, code) = match fill {
        Some((scan, code)) if scan != 0 => ((scan % 0x7FFF_FFFF) as i32 + 1, code),
        _ => (0, ""),
    };
    if state.get_fill_serial() != serial {
        state.set_fill_text(code.into());
        state.set_fill_serial(serial);
    }
}

/// The join-confirm dialog (R90) and the no-ack message (R95); `None` empties each. Public for
/// the snapshot tests.
pub fn render_join_confirm(
    app: &AppWindow,
    confirm: Option<&JoinConfirmVm>,
    notice: Option<&NoticeVm>,
) {
    let state = app.global::<JoinConfirmState>();
    state.set_open(confirm.is_some());
    state.set_request(
        confirm
            .map(|c| c.request.0.to_string())
            .unwrap_or_default()
            .into(),
    );
    state.set_device(confirm.map_or("", |c| c.device.as_str()).into());
    state.set_vault(confirm.map_or("", |c| c.vault.as_str()).into());
    state.set_code(confirm.map_or("", |c| c.code.as_str()).into());
    state.set_label(confirm.map_or("", |c| c.label.as_str()).into());
    state.set_allow_ready(confirm.is_some_and(|c| c.allow_ready));
    state.set_relay_line(confirm.map_or("", |c| c.relay_line.as_str()).into());
    state.set_notice_open(notice.is_some());
    state.set_notice_device(notice.map_or("", |n| n.device.as_str()).into());
    state.set_notice_vault(notice.map_or("", |n| n.vault.as_str()).into());
    state.set_notice_label(notice.map_or("", |n| n.label.as_str()).into());
}

/// The Settings sheet (R94, Task 11); `None` empties it. Public for the snapshot tests.
pub fn render_settings(app: &AppWindow, vm: Option<&SettingsVm>) {
    let state = app.global::<SettingsState>();
    state.set_open(vm.is_some());
    state.set_general_shown(vm.is_some_and(|v| v.shown == SettingsSection::General));
    state.set_devices_shown(vm.is_some_and(|v| v.shown == SettingsSection::Devices));
    state.set_apps_shown(vm.is_some_and(|v| v.shown == SettingsSection::ConnectedApps));
    render_general(app, vm.map(|v| &v.general));
    // Browser extension design 2026-11-19 §8 (`connect.rs`).
    connect::render_connected_apps(app, vm.map(|v| &v.apps));
    let sections = vm.map_or_else(Vec::new, |v| {
        v.sections
            .iter()
            .map(|label| ChoiceItem {
                key: label.as_str().into(),
                label: label.as_str().into(),
                disabled: false,
            })
            .collect()
    });
    if let Some(rows) = changed(&state.get_sections(), sections) {
        state.set_sections(rows);
    }
    state.set_section(vm.map_or(0, |v| i32::try_from(v.section).unwrap_or(0)));
    let rows = vm.map_or_else(Vec::new, |v| {
        v.rows
            .iter()
            .map(|row| SettingsRow {
                text: row.text.as_str().into(),
                detail: row.detail.as_str().into(),
                heading: row.heading,
            })
            .collect()
    });
    if let Some(rows) = changed(&state.get_rows(), rows) {
        state.set_rows(rows);
    }
    state.set_message(vm.map_or("", |v| v.message.as_str()).into());
}

/// The "Sync details" sheet (sync details design §5); `None` empties it. The device list is set
/// only when it changed. Public for the snapshot tests.
pub fn render_sync_details(app: &AppWindow, vm: Option<&SyncDetailsVm>) {
    let state = app.global::<SyncDetailsState>();
    state.set_open(vm.is_some());
    state.set_vault_name(vm.map_or("", |v| v.vault_name.as_str()).into());
    state.set_fingerprint(vm.map_or("", |v| v.fingerprint.as_str()).into());
    state.set_fingerprint_lead(vm.map_or("", |v| v.fingerprint_lead.as_str()).into());
    state.set_fingerprint_hash(vm.map_or("", |v| v.fingerprint_hash.as_str()).into());
    let rows = vm.map_or_else(Vec::new, |v| {
        v.devices
            .iter()
            .map(|d| SyncDeviceRow {
                name: d.name.as_str().into(),
                had_all: d.had_all.as_str().into(),
                has_all: d.has_all.as_str().into(),
            })
            .collect()
    });
    if let Some(rows) = changed(&state.get_devices(), rows) {
        state.set_devices(rows);
    }
    state.set_no_devices(vm.is_some_and(|v| v.no_devices));
}

/// Settings → General (R124, R125); `None` empties it. It holds no password: the three fields
/// are the user's, and they empty themselves when `password-cleared` changes (R125), on a new
/// session (R25) and when the sheet closes.
fn render_general(app: &AppWindow, vm: Option<&GeneralVm>) {
    let state = app.global::<SettingsState>();
    let choices = vm.map_or_else(Vec::new, |g| {
        g.choices
            .iter()
            .map(|c| ChoiceItem {
                key: c.minutes.to_string().into(),
                label: c.label.as_str().into(),
                disabled: false,
            })
            .collect()
    });
    if let Some(rows) = changed(&state.get_auto_lock_choices(), choices) {
        state.set_auto_lock_choices(rows);
    }
    state.set_auto_lock_index(
        vm.and_then(|g| g.chosen)
            .and_then(|i| i32::try_from(i).ok())
            .unwrap_or(-1),
    );
    state.set_auto_lock_saving(vm.is_none_or(|g| g.saving));
    let text = |f: fn(&GeneralVm) -> &str| -> SharedString { vm.map_or("", f).into() };
    state.set_auto_lock_error(text(|g| &g.save_error));
    state.set_current_error(text(|g| &g.current_error));
    state.set_new_error(text(|g| &g.new_error));
    state.set_confirm_error(text(|g| &g.confirm_error));
    state.set_password_done(text(|g| &g.done));
    state.set_password_failure(text(|g| &g.failure));
    state.set_password_busy(vm.is_some_and(|g| g.busy));
    // Only a change matters: it wraps into the Slint `int`.
    state.set_password_cleared(vm.map_or(0, |g| (g.cleared & 0x7FFF_FFFF) as i32));
    // Task 12 (R146): the Touch ID switch.
    state.set_touch_id_on(vm.is_some_and(|g| g.touch_id_on));
    state.set_touch_id_enabled(vm.is_some_and(|g| g.touch_id_enabled));
    state.set_touch_id_line(text(|g| &g.touch_id_line));
    state.set_touch_id_error(text(|g| &g.touch_id_error));
    // "Keep running in the menu bar when the window closes" (`controller/window.rs`).
    state.set_keep_running_on(vm.is_some_and(|g| g.keep_running_on));
    state.set_keep_running_enabled(vm.is_some_and(|g| g.keep_running_enabled));
    state.set_keep_running_error(text(|g| &g.keep_running_error));
}

/// The edit form: `EditState`, and `SecretEditState` for a Secret. Off the main window, none
/// (R50). It holds the guard, as `render`.
fn render_form<T: Transport>(app: &AppWindow, c: &AppController<T>) {
    let form = c.ui.edit.as_ref().filter(|_| c.ui.page == Page::Main);
    render_edit(app, form, c.own_fork_warning(), c.form_site().as_deref());
    render_secret(app, form, c.secret_layout(), c.secret_loading());
    // Task 8 (R70): the Folder picker of the form; empty with no form.
    let (choices, current) = match form {
        Some(_) => c.form_folders(),
        None => (Vec::new(), 0),
    };
    render_folder_picker(app, &choices, current);
}

/// The Folder picker of the open form (R70): its choices and the one that shows; no choice
/// empties it. Public for the snapshot tests.
pub fn render_folder_picker(app: &AppWindow, choices: &[FolderChoice], current: usize) {
    let edit = app.global::<EditState>();
    let items = choices
        .iter()
        .map(|choice| ChoiceItem {
            key: choice.folder.map(|f| f.to_hex()).unwrap_or_default().into(),
            label: choice.label.as_str().into(),
            disabled: false,
        })
        .collect();
    if let Some(rows) = changed(&edit.get_folders(), items) {
        edit.set_folders(rows);
    }
    edit.set_folder_index(i32::try_from(current).unwrap_or(0));
}

/// Maps the main window's view model into `MainState`. Public for the snapshot tests, which
/// draw hand-made view models through this same mapping.
pub fn render_main(app: &AppWindow, vm: &MainVm) {
    let main = app.global::<MainState>();
    let sidebar_item = |row: &SidebarRow| SidebarItem {
        key: row.key.token().into(),
        label: row.label.as_str().into(),
        count: row.count.to_string().into(),
        depth: i32::from(row.depth),
        selected: vm.selected.contains(&row.key),
        // Task 8: the row actions and the drop targets (R71, R74).
        vault_row: matches!(row.key, RowKey::Vault(_)),
        folder_row: matches!(row.key, RowKey::Folder(..)),
        drop_target: matches!(row.key, RowKey::Folder(..) | RowKey::NoFolder(_)),
        // Task 9 (R93).
        leaving: row.leaving,
    };
    let (kinds, vaults): (Vec<&SidebarRow>, Vec<&SidebarRow>) = vm
        .sidebar
        .iter()
        .partition(|row| matches!(row.key, RowKey::Kind(_)));
    let vaults = vaults.into_iter().map(sidebar_item).collect();
    if let Some(rows) = changed(&main.get_vault_rows(), vaults) {
        main.set_vault_rows(rows);
    }
    let kinds = kinds.into_iter().map(sidebar_item).collect();
    if let Some(rows) = changed(&main.get_kind_rows(), kinds) {
        main.set_kind_rows(rows);
    }
    main.set_has_vaults(vm.sidebar.iter().any(|r| matches!(r.key, RowKey::Vault(_))));
    update_entries(&main, &vm.rows);
    // A key that matches no row selects none.
    main.set_selected_entry(
        vm.rows
            .iter()
            .find(|row| vm.selected_entry == Some(row.id))
            .map(entry_key)
            .unwrap_or_default(),
    );
    main.set_searching(vm.searching);
    main.set_list_title(vm.list_title.as_str().into());
    main.set_list_place(vm.list_place.as_str().into());
    main.set_list_count(vm.list_count.as_str().into());
    main.set_empty_text(vm.empty_text.as_str().into());
    main.set_status(match &vm.status {
        Some(status) => StatusItem {
            shown: true,
            devices: status.devices.as_deref().unwrap_or_default().into(),
            text: status.text.as_str().into(),
            detail: status.detail.as_deref().unwrap_or_default().into(),
            warning: status.warning,
            in_sync: status.in_sync,
            show_toggle: status.show_relay_toggle,
            allow_relay: status.allow_relay,
        },
        None => StatusItem::default(),
    });
    let banners = vm.banners.iter().map(banner_item).collect();
    if let Some(rows) = changed(&main.get_banners(), banners) {
        main.set_banners(rows);
    }
    let form = vm.create_vault.as_ref();
    main.set_create_vault_open(form.is_some());
    main.set_create_vault_busy(form.is_some_and(|f| f.busy));
    main.set_create_vault_error(
        form.and_then(|f| f.error.as_deref())
            .unwrap_or_default()
            .into(),
    );
    // Task 6: the new-item menu, the confirmation and the detail pane.
    main.set_can_create(vm.can_create);
    main.set_auto_lock_line(vm.auto_lock_line.as_str().into());
    let kinds = if vm.can_create {
        NEW_ITEM_KINDS
            .iter()
            .map(|&kind| ChoiceItem {
                key: kind.as_u8().to_string().into(),
                label: kind_name(kind).into(),
                disabled: false,
            })
            .collect()
    } else {
        Vec::new()
    };
    if let Some(rows) = changed(&main.get_new_kinds(), kinds) {
        main.set_new_kinds(rows);
    }
    let confirm = vm.confirm.as_ref();
    main.set_confirm_open(confirm.is_some());
    main.set_confirm_title(confirm.map_or("", |c| c.title.as_str()).into());
    main.set_confirm_text(confirm.map_or("", |c| c.text.as_str()).into());
    main.set_confirm_button(confirm.map_or("", |c| c.confirm.as_str()).into());
    main.set_confirm_cancel(confirm.map_or("", |c| c.cancel.as_str()).into());
    // Task 8: the folder sheet and the target picker of "Move to vault…".
    let sheet = vm.folder_sheet.as_ref();
    main.set_folder_sheet_open(sheet.is_some());
    main.set_folder_sheet_title(sheet.map_or("", |s| s.title.as_str()).into());
    main.set_folder_sheet_name(sheet.map_or("", |s| s.name.as_str()).into());
    main.set_folder_sheet_busy(sheet.is_some_and(|s| s.busy));
    main.set_folder_sheet_error(
        sheet
            .and_then(|s| s.error.as_deref())
            .unwrap_or_default()
            .into(),
    );
    let picker = vm.move_sheet.as_ref();
    main.set_move_open(picker.is_some());
    main.set_move_text(picker.map_or("", |m| m.text.as_str()).into());
    let targets = picker.map_or_else(Vec::new, |m| {
        m.targets
            .iter()
            .map(|t| ChoiceItem {
                key: t.vault.to_hex().into(),
                label: t.label.as_str().into(),
                disabled: false,
            })
            .collect()
    });
    if let Some(rows) = changed(&main.get_move_targets(), targets) {
        main.set_move_targets(rows);
    }
    render_detail(app, vm.detail.as_ref());
}

/// Maps the detail pane's view model into `DetailState`; `None` empties it. Its rows hold no
/// concealed value (the masks only); the code of a Login comes with it.
fn render_detail(app: &AppWindow, detail: Option<&DetailVm>) {
    let state = app.global::<DetailState>();
    let rows = detail.map_or_else(Vec::new, |d| d.rows.iter().map(field_item).collect());
    if let Some(rows) = changed(&state.get_rows(), rows) {
        state.set_rows(rows);
    }
    state.set_shown(detail.is_some());
    state.set_title(detail.map_or("", |d| d.title.as_str()).into());
    let kind = detail.map(|d| d.kind);
    state.set_kind(kind.map_or(0, |k| i32::from(k.as_u8())));
    let tile = detail.map(|d| tile::tile(&d.title, d.kind));
    state.set_tile(tile.as_ref().map_or(0, |t| t.colour));
    state.set_letter(tile.map_or_else(String::new, |t| t.letter).into());
    let subtitle = detail.map_or_else(String::new, |d| match &d.folder_name {
        Some(folder) => format!("{} · {folder}", kind_name(d.kind)),
        None => kind_name(d.kind).to_owned(),
    });
    state.set_subtitle(subtitle.into());
    state.set_lost_version(
        detail
            .and_then(|d| d.lost_version.as_deref())
            .unwrap_or_default()
            .into(),
    );
    state.set_error(
        detail
            .and_then(|d| d.error.as_deref())
            .unwrap_or_default()
            .into(),
    );
    state.set_can_edit(detail.is_some_and(|d| d.can_edit));
    state.set_can_move(detail.is_some_and(|d| d.can_move));
    state.set_moving(detail.is_some_and(|d| d.moving));
    state.set_confirm_line(
        detail
            .and_then(|d| d.confirm_on_use.as_deref())
            .unwrap_or_default()
            .into(),
    );
    render_totp(app, detail.and_then(|d| d.totp.as_ref()));
}

fn field_item(row: &FieldRow) -> FieldItem {
    FieldItem {
        field: row.field.as_str().into(),
        label: row.label.as_str().into(),
        value: row.value.as_str().into(),
        concealed: row.concealed,
        copyable: row.copyable,
        multiline: row.multiline,
        file: row.file,
        is_code: row.is_code(),
        wrap_anywhere: row.wraps_anywhere(),
        note: row.note.as_deref().unwrap_or_default().into(),
    }
}

/// The one revealed value of the detail (§7: only here and in `UiState.revealed`): its field and
/// value; `None` empties both. Public for the snapshot tests.
pub fn render_revealed(app: &AppWindow, revealed: Option<(&str, &str)>) {
    let state = app.global::<DetailState>();
    let (field, value) = revealed.unwrap_or_default();
    state.set_revealed_field(field.into());
    state.set_revealed_value(value.into());
}

/// The one-time code of the detail: "287 082" and the seconds it holds; `None` empties it and
/// stops the 1 s timer. Public for the snapshot tests.
pub fn render_totp(app: &AppWindow, totp: Option<&TotpVm>) {
    let state = app.global::<DetailState>();
    let (code, left) = match totp {
        Some(t) if t.valid => (grouped_code(&t.code), format!("{} s", t.seconds_left)),
        Some(_) => ("Not a valid one-time code secret".to_owned(), String::new()),
        None => (String::new(), String::new()),
    };
    state.set_totp_code(code.into());
    state.set_totp_left(left.into());
    state.set_totp_running(totp.is_some_and(|t| t.valid));
}

/// "287082" as "287 082", "12345678" as "1234 5678".
fn grouped_code(code: &str) -> String {
    if code.len() >= 6 && code.len().is_multiple_of(2) && code.is_ascii() {
        let (a, b) = code.split_at(code.len() / 2);
        format!("{a} {b}")
    } else {
        code.to_owned()
    }
}

/// Maps the open edit form into `EditState`; `None` empties it (R50). The fields are written only
/// when the form's number differs from the one the window holds: the user's typing stays until
/// Save hands it over (`read_form`). `site`: a passkey's `rp_id`, shown and not edited. Public
/// for the snapshot tests.
pub fn render_edit(
    app: &AppWindow,
    form: Option<&EditForm>,
    fork_warning: Option<&str>,
    site: Option<&str>,
) {
    let edit = app.global::<EditState>();
    // Forms are numbered from 1; 0 is no form.
    let generation = form.map_or(0, |f| (f.generation % 0x7FFF_FFFF) as i32 + 1);
    if edit.get_generation() != generation {
        write_fields(&edit, form.map(|f| &f.kind));
        edit.set_generation(generation);
    }
    edit.set_open(form.is_some());
    let kind = form.map(|f| f.kind.kind());
    edit.set_is_login(kind == Some(Kind::Login));
    edit.set_is_ssh_key(kind == Some(Kind::SshKey));
    edit.set_is_card(kind == Some(Kind::Card));
    edit.set_is_identity(kind == Some(Kind::Identity));
    edit.set_is_passkey(kind == Some(Kind::Passkey));
    edit.set_is_secret(kind == Some(Kind::Secret));
    let heading = form.map_or_else(String::new, |f| {
        let name = kind_name(f.kind.kind()).to_lowercase();
        let name = if name == "ssh key" {
            "SSH key".into()
        } else {
            name
        };
        match f.entry {
            None => format!("New {name}"),
            Some(_) => format!("Edit {name}"),
        }
    });
    edit.set_heading(heading.into());
    edit.set_busy(form.is_some_and(|f| f.busy));
    edit.set_title_error(
        form.and_then(|f| f.title_error.as_deref())
            .unwrap_or_default()
            .into(),
    );
    edit.set_error(
        form.and_then(|f| f.error.as_deref())
            .unwrap_or_default()
            .into(),
    );
    edit.set_fork_warning(form.and(fork_warning).unwrap_or_default().into());
    edit.set_rp_id(form.and(site).unwrap_or_default().into());
    let generator = form.and_then(|f| f.generator.as_ref());
    edit.set_generator_open(generator.is_some());
    edit.set_generator(generator_item(
        &generator.map(|g| g.options.clone()).unwrap_or_default(),
    ));
    edit.set_generated(
        generator
            .and_then(|g| g.value.as_ref())
            .map_or("", |v| v.as_str())
            .into(),
    );
    edit.set_generator_error(
        generator
            .and_then(|g| g.error.as_deref())
            .unwrap_or_default()
            .into(),
    );
}

/// Writes the fields of `kind` into the window, and empties every other.
fn write_fields(edit: &EditState<'_>, kind: Option<&KindForm>) {
    let s = |text: &str| SharedString::from(text);
    for set in [
        EditState::set_title,
        EditState::set_notes,
        EditState::set_username,
        EditState::set_password,
        EditState::set_urls,
        EditState::set_totp_secret,
        EditState::set_private_key,
        EditState::set_public_key,
        EditState::set_comment,
        EditState::set_holder,
        EditState::set_number,
        EditState::set_expiry,
        EditState::set_cvv,
        EditState::set_first_name,
        EditState::set_middle_name,
        EditState::set_last_name,
        EditState::set_company,
        EditState::set_address_line1,
        EditState::set_address_line2,
        EditState::set_city,
        EditState::set_region,
        EditState::set_postal_code,
        EditState::set_country,
        EditState::set_phone,
        EditState::set_email,
        EditState::set_rp_name,
        EditState::set_user_name,
    ] {
        set(edit, SharedString::new());
    }
    edit.set_confirm_on_use(false);
    match kind {
        Some(KindForm::Login(f)) => {
            edit.set_title(s(&f.title));
            edit.set_username(s(&f.username));
            edit.set_password(s(&f.password));
            edit.set_urls(s(&f.urls));
            edit.set_totp_secret(s(&f.totp_secret));
            edit.set_notes(s(&f.notes));
        }
        Some(KindForm::SshKey(f)) => {
            edit.set_title(s(&f.title));
            edit.set_private_key(s(&f.private_key_pem));
            edit.set_public_key(s(&f.public_key));
            edit.set_comment(s(&f.comment));
            edit.set_confirm_on_use(f.confirm_on_use);
        }
        Some(KindForm::Card(f)) => {
            edit.set_title(s(&f.title));
            edit.set_holder(s(&f.holder));
            edit.set_number(s(&f.number));
            edit.set_expiry(s(&f.expiry));
            edit.set_cvv(s(&f.cvv));
            edit.set_notes(s(&f.notes));
        }
        Some(KindForm::Identity(f)) => {
            edit.set_title(s(&f.title));
            edit.set_first_name(s(&f.first_name));
            edit.set_middle_name(s(&f.middle_name));
            edit.set_last_name(s(&f.last_name));
            edit.set_company(s(&f.company));
            edit.set_address_line1(s(&f.address_line1));
            edit.set_address_line2(s(&f.address_line2));
            edit.set_city(s(&f.city));
            edit.set_region(s(&f.region));
            edit.set_postal_code(s(&f.postal_code));
            edit.set_country(s(&f.country));
            edit.set_phone(s(&f.phone));
            edit.set_email(s(&f.email));
            edit.set_notes(s(&f.notes));
        }
        Some(KindForm::Passkey(f)) => {
            edit.set_rp_name(s(&f.rp_name));
            edit.set_user_name(s(&f.user_name));
        }
        // The fields are `SecretEditState` rows (`render_secret`).
        Some(KindForm::Secret(f)) => {
            edit.set_title(s(&f.title));
            edit.set_notes(s(&f.notes));
        }
        None => {}
    }
}

/// The fields of a `kind` form as the window holds them (the user's typing). The concealed ones
/// go into a `Zeroizing<String>` at once.
fn read_form(edit: &EditState<'_>, kind: Kind) -> Option<KindForm> {
    let text = |value: SharedString| value.as_str().to_owned();
    Some(match kind {
        Kind::Login => KindForm::Login(LoginForm {
            title: text(edit.get_title()),
            username: text(edit.get_username()),
            password: secret(&edit.get_password()),
            urls: text(edit.get_urls()),
            totp_secret: secret(&edit.get_totp_secret()),
            notes: text(edit.get_notes()),
        }),
        Kind::SshKey => KindForm::SshKey(SshKeyForm {
            title: text(edit.get_title()),
            private_key_pem: secret(&edit.get_private_key()),
            public_key: text(edit.get_public_key()),
            comment: text(edit.get_comment()),
            confirm_on_use: edit.get_confirm_on_use(),
        }),
        Kind::Card => KindForm::Card(CardForm {
            title: text(edit.get_title()),
            holder: text(edit.get_holder()),
            number: secret(&edit.get_number()),
            expiry: text(edit.get_expiry()),
            cvv: secret(&edit.get_cvv()),
            notes: text(edit.get_notes()),
        }),
        Kind::Identity => KindForm::Identity(IdentityForm {
            title: text(edit.get_title()),
            first_name: text(edit.get_first_name()),
            middle_name: text(edit.get_middle_name()),
            last_name: text(edit.get_last_name()),
            company: text(edit.get_company()),
            address_line1: text(edit.get_address_line1()),
            address_line2: text(edit.get_address_line2()),
            city: text(edit.get_city()),
            region: text(edit.get_region()),
            postal_code: text(edit.get_postal_code()),
            country: text(edit.get_country()),
            phone: text(edit.get_phone()),
            email: text(edit.get_email()),
            notes: text(edit.get_notes()),
        }),
        Kind::Passkey => KindForm::Passkey(PasskeyForm {
            rp_name: text(edit.get_rp_name()),
            user_name: text(edit.get_user_name()),
        }),
        // A Secret form is the controller's own (`save_secret`).
        Kind::Secret | Kind::Folder | Kind::VaultMeta => return None,
    })
}

/// Maps an open Secret form into `SecretEditState`; `None`, or another kind, empties it (R50).
/// The rows are written again only when the form or its layout number
/// (`AppController::secret_layout`) changes, so the typing stays in the inputs; then as a new
/// model, so that every row is made again with the controller's values (an input that the user
/// typed into no longer follows its binding). A row holds a text value, or a bytes value's size,
/// never its bytes (R65). `loading`: a file of the form loads (R77): the meter says so and Save
/// waits. Public for the snapshot tests.
pub fn render_secret(app: &AppWindow, form: Option<&EditForm>, layout: u64, loading: bool) {
    let state = app.global::<SecretEditState>();
    let secret = form.and_then(|f| match &f.kind {
        KindForm::Secret(s) => Some((f.generation, s)),
        _ => None,
    });
    // Numbered from 1; 0 is no Secret form.
    let number = |n: u64| (n % 0x7FFF_FFFF) as i32 + 1;
    let (generation, layout) = secret.map_or((0, 0), |(g, _)| (number(g), number(layout)));
    if state.get_generation() != generation || state.get_layout() != layout {
        let rows: Vec<SecretFieldItem> = secret.map_or_else(Vec::new, |(_, s)| {
            s.fields.iter().map(secret_field_item).collect()
        });
        state.set_fields(ModelRc::from(Rc::new(VecModel::from(rows))));
        state.set_generation(generation);
        state.set_layout(layout);
    }
    state.set_confirm_on_use(secret.is_some_and(|(_, s)| s.confirm_on_use));
    // R64: one source for the toggle's label and the detail's line.
    state.set_confirm_label(if secret.is_some() { CONFIRM_LINE } else { "" }.into());
    state.set_loading(secret.is_some() && loading);
    state.set_size(
        secret
            .map_or_else(String::new, |(_, s)| s.meter_text(loading))
            .into(),
    );
    state.set_errors(
        secret
            .map_or_else(String::new, |(_, s)| s.errors.join("\n"))
            .into(),
    );
}

/// One row of the Secret form: a text value, or the size of a bytes value (R65).
fn secret_field_item(field: &SecretFieldForm) -> SecretFieldItem {
    let (text, bytes) = match &field.value {
        FieldValueForm::Text(text) => (text.as_str(), false),
        FieldValueForm::Bytes { .. } => ("", true),
    };
    SecretFieldItem {
        name: field.name.as_str().into(),
        text: text.into(),
        bytes,
        size: field.value.size_label().unwrap_or_default().into(),
        concealed: field.concealed,
    }
}

fn generator_item(options: &GeneratorOptions) -> GeneratorItem {
    let int = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    GeneratorItem {
        passphrase: options.passphrase,
        length: int(options.length),
        lower: options.lower,
        upper: options.upper,
        digits: options.digits,
        symbols: options.symbols,
        words: int(options.words),
        separator: options.separator.as_str().into(),
        capitalize: options.capitalize,
    }
}

/// The choices of the panel. A negative number (none is drawn) becomes 0, which core refuses.
fn generator_options(item: &GeneratorItem) -> GeneratorOptions {
    let count = |n: i32| usize::try_from(n).unwrap_or(0);
    GeneratorOptions {
        passphrase: item.passphrase,
        length: count(item.length),
        lower: item.lower,
        upper: item.upper,
        digits: item.digits,
        symbols: item.symbols,
        words: count(item.words),
        separator: item.separator.as_str().to_owned(),
        capitalize: item.capitalize,
    }
}

/// A new model of `items`, or `None` when `current` holds the same rows. `render` runs after
/// every core event; a new model rebuilds every row of its list (10,000 at most, and the hover
/// state with them), so an unchanged list keeps its model.
fn changed<T: Clone + PartialEq + 'static>(
    current: &ModelRc<T>,
    items: Vec<T>,
) -> Option<ModelRc<T>> {
    let same = current.row_count() == items.len()
        && items
            .iter()
            .enumerate()
            .all(|(i, item)| current.row_data(i).as_ref() == Some(item));
    (!same).then(|| ModelRc::from(Rc::new(VecModel::from(items))))
}

/// Makes `current` show `items`, the rows of a list with a key each (`key`). With the same keys in
/// the same order, only the rows that changed are set, in the same `VecModel`: Slint keeps each
/// row, so a check box that has the keyboard keeps it after Space (R126, R131), and its `checked`
/// follows the new row (`controlled`: its binding stays). Then, and for an unchanged list, `None`;
/// else a new model to set (`changed`).
fn update_in_place<T: Clone + PartialEq + 'static, K: PartialEq>(
    current: &ModelRc<T>,
    items: Vec<T>,
    key: impl Fn(&T) -> K,
) -> Option<ModelRc<T>> {
    let same_keys = current.row_count() == items.len()
        && items.iter().enumerate().all(|(i, item)| {
            current
                .row_data(i)
                .is_some_and(|row| key(&row) == key(item))
        });
    if same_keys && let Some(model) = current.as_any().downcast_ref::<VecModel<T>>() {
        for (i, item) in items.into_iter().enumerate() {
            if model.row_data(i).as_ref() != Some(&item) {
                model.set_row_data(i, item);
            }
        }
        return None;
    }
    changed(current, items)
}

/// The length of an entry row's key: 64 + 1 + 32 characters.
const KEY_LEN: usize = 97;

/// The key of an entry row, `<vault hex>:<entry hex>` (lowercase, as `to_hex`), on the stack.
fn key_bytes(vault: &VaultId, entry: &EntryId) -> [u8; KEY_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [b':'; KEY_LEN];
    for (i, byte) in vault.0.iter().chain(entry.0.iter()).enumerate() {
        // After the vault's 32 bytes, one place for the ':'.
        let at = if i < 32 { 2 * i } else { 2 * i + 1 };
        out[at] = HEX[usize::from(byte >> 4)];
        out[at + 1] = HEX[usize::from(byte & 0x0F)];
    }
    out
}

/// The key of an entry row: `<vault hex>:<entry hex>` (`parse_entry_key` reads it back).
fn entry_key(row: &EntryRow) -> SharedString {
    let bytes = key_bytes(&row.vault, &row.id);
    std::str::from_utf8(&bytes).map_or_else(|_| SharedString::new(), SharedString::from)
}

/// `item` shows `row`: its fields compared in place (the letter follows the kind), with no key
/// string built.
fn shows(item: &EntryItem, row: &EntryRow) -> bool {
    item.kind == i32::from(row.kind.as_u8())
        && item.lost_version == row.lost_version
        && item.title.as_str() == row.title
        && item.subtitle.as_str() == row.subtitle
        && item.key.as_bytes() == key_bytes(&row.vault, &row.id)
}

/// The writes into the entries models so far (R60a): a new model or a `set_vec` counts 1, each
/// `set_row_data`, `insert` and `remove` 1. For the tests ([`entries_model_writes`]).
static ENTRY_MODEL_WRITES: AtomicU64 = AtomicU64::new(0);

/// Tests only (R60a): the writes into the entries models so far, in this process.
pub fn entries_model_writes() -> u64 {
    ENTRY_MODEL_WRITES.load(Ordering::Relaxed)
}

/// The most rows that a list update replaces one by one; a larger change replaces the content at
/// once (a `VecModel` insert or remove moves every row after it).
const ROW_UPDATES: usize = 64;

/// Makes the entries model show `rows` (R51: up to 10,000 rows, and a render after every core
/// event and every click, a row select among them). The model is the same `VecModel` for the
/// whole window: an unchanged list costs one compare of each row and builds no item; a few
/// changed, added or removed rows (an entry change) replace only the rows between the equal head
/// and the equal tail, so the list keeps its scroll position. A larger change (another vault, a
/// first sync) replaces the content at once.
fn update_entries(main: &MainState<'_>, rows: &[EntryRow]) {
    let wrote = |n: usize| ENTRY_MODEL_WRITES.fetch_add(n as u64, Ordering::Relaxed);
    let current = main.get_entries();
    let Some(model) = current.as_any().downcast_ref::<VecModel<EntryItem>>() else {
        let items: Vec<EntryItem> = rows.iter().map(entry_item).collect();
        main.set_entries(ModelRc::from(Rc::new(VecModel::from(items))));
        wrote(1);
        return;
    };
    let old = model.row_count();
    let same = |i: usize, row: &EntryRow| model.row_data(i).is_some_and(|item| shows(&item, row));
    let head = (0..old.min(rows.len()))
        .take_while(|&i| same(i, &rows[i]))
        .count();
    if head == old && head == rows.len() {
        return;
    }
    let tail = (0..(old - head).min(rows.len() - head))
        .take_while(|&k| same(old - 1 - k, &rows[rows.len() - 1 - k]))
        .count();
    let (old_middle, new_middle) = (old - head - tail, rows.len() - head - tail);
    if old_middle.max(new_middle) > ROW_UPDATES {
        model.set_vec(rows.iter().map(entry_item).collect::<Vec<_>>());
        wrote(1);
        return;
    }
    let both = old_middle.min(new_middle);
    wrote(old_middle.max(new_middle));
    for k in 0..both {
        model.set_row_data(head + k, entry_item(&rows[head + k]));
    }
    for _ in both..old_middle {
        model.remove(head + both);
    }
    for k in both..new_middle {
        model.insert(head + k, entry_item(&rows[head + k]));
    }
}

fn entry_item(row: &EntryRow) -> EntryItem {
    let tile = tile::tile(&row.title, row.kind);
    EntryItem {
        key: entry_key(row),
        title: row.title.as_str().into(),
        subtitle: row.subtitle.as_str().into(),
        kind: i32::from(row.kind.as_u8()),
        tile: tile.colour,
        letter: tile.letter.into(),
        lost_version: row.lost_version,
    }
}

/// The name of a kind in the detail and the new-item menu.
fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Login => "Login",
        Kind::SshKey => "SSH key",
        Kind::Card => "Card",
        Kind::Identity => "Identity",
        Kind::Passkey => "Passkey",
        Kind::Secret => "Secret",
        Kind::VaultMeta | Kind::Folder => "",
    }
}

/// The letter of an entry tile.
fn kind_letter(kind: Kind) -> &'static str {
    match kind {
        Kind::Login => "L",
        Kind::SshKey => "K",
        Kind::Card => "C",
        Kind::Identity => "I",
        Kind::Passkey => "P",
        Kind::Secret => "S",
        Kind::VaultMeta | Kind::Folder => "",
    }
}

fn banner_item(banner: &Banner) -> BannerItem {
    let (action, action_id) = match banner.action {
        Some(BannerAction::OpenLocalNetworkSettings) => {
            ("Open System Settings", ACTION_LOCAL_NETWORK)
        }
        None => ("", ""),
    };
    BannerItem {
        vault: banner.vault.as_deref().unwrap_or_default().into(),
        subject: banner.subject.as_deref().unwrap_or_default().into(),
        text: banner.text.as_str().into(),
        action: action.into(),
        action_id: action_id.into(),
    }
}
