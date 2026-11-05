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

use std::rc::Rc;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use p2pass_net_iroh::IrohTransport;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::controller::{
    AppController, Banner, BannerAction, EntryRow, LOCAL_NETWORK_SETTINGS_URL, MainVm, Page,
    RowKey, SidebarRow,
};
use crate::core_api::{Kind, Transport};
use crate::runtime::{Rt, RtHandle};
use crate::{
    AppWindow, BannerItem, EntryItem, MainState, Page as UiPage, Session, SidebarItem, StatusItem,
};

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
        move || {
            // No core work beyond `core.lock()`, so no followups.
            link.call(|ctl, _| AppController::guard(ctl).lock());
        }
    });
    install_main_callbacks(app, &link);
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
}

/// The `action-id` of the "Open System Settings" button of the LAN banner.
const ACTION_LOCAL_NETWORK: &str = "local-network-settings";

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
    app.set_toast(ui.toast.as_deref().unwrap_or_default().into());
    let main = app.global::<MainState>();
    // The search field: an edit set `ui.query` already, so this changes the text only when the
    // controller cleared the query (a sidebar click, a lock). No callback runs on this set.
    main.set_query(ui.query.as_str().into());
    let vm = if ui.page == Page::Main {
        c.main_vm(Instant::now())
    } else {
        MainVm::default()
    };
    render_main(app, &vm);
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
    let entries = vm.rows.iter().map(entry_item).collect();
    if let Some(rows) = changed(&main.get_entries(), entries) {
        main.set_entries(rows);
    }
    // A key that matches no row selects none.
    main.set_selected_entry(
        vm.rows
            .iter()
            .find(|row| vm.selected_entry == Some(row.id))
            .map(entry_key)
            .unwrap_or_default()
            .into(),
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

/// The key of an entry row: `<vault hex>:<entry hex>` (Task 6 reads it back).
fn entry_key(row: &EntryRow) -> String {
    format!("{}:{}", row.vault.to_hex(), row.id.to_hex())
}

fn entry_item(row: &EntryRow) -> EntryItem {
    EntryItem {
        key: entry_key(row).into(),
        title: row.title.as_str().into(),
        subtitle: row.subtitle.as_str().into(),
        kind: i32::from(row.kind.as_u8()),
        letter: kind_letter(row.kind).into(),
        lost_version: row.lost_version,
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
