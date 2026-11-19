//! The connected-app server's side of the bridge (browser extension design 2026-11-19 §7.1, §8):
//! [`BridgeConnectUi`], the app's [`ConnectUi`], the pairing dialog's callbacks and render, and
//! those of Settings › Connected apps.
//!
//! The server calls [`BridgeConnectUi`] on its runtime threads. Each method only posts to the
//! event loop (`upgrade_in_event_loop`) and returns; the controller's guard is taken only there,
//! on the UI thread. The pairing dialog opens there (`open_pairing`), then the window shows and
//! the app activates as "Open main window" of the menu bar icon does, with no display: the window
//! keeps its place and comes to the active Space (`tray::show_and_activate`, with its idle check
//! first: a lock that is due takes the dialog with it, and the browser gets Don't Allow).
//! `ShowApp` and `OpenEntry` show the window the same way, `OpenEntry` after it selected the
//! entry. A post that finds the event loop gone (the app quits) drops its closure: a pairing
//! reply in it is Don't Allow.

use std::sync::{Arc, Mutex, Weak};

use slint::{ComponentHandle, SharedString};

use super::{Ctl, Link, render, tray, update_in_place};
use crate::connect::{ConnectUi, PairingId, PairingReply};
use crate::controller::{AppController, ConnectedAppsVm, PairingVm};
use crate::core_api::{ClientId, EntryId, Transport, VaultId};
use crate::runtime::{Rt, RtHandle};
use crate::{AppWindow, ConnectedAppRow, PairingState, PairingVault, SettingsState};

/// The app's [`ConnectUi`]. It holds weak references only: the window and the controller live in
/// `main`.
pub struct BridgeConnectUi {
    app: slint::Weak<AppWindow>,
    ctl: Weak<Mutex<Ctl>>,
    rt: RtHandle,
}

impl BridgeConnectUi {
    pub fn new(app: &AppWindow, ctl: &Arc<Mutex<Ctl>>, rt: &Rt) -> BridgeConnectUi {
        BridgeConnectUi {
            app: app.as_weak(),
            ctl: Arc::downgrade(ctl),
            rt: rt.handle(),
        }
    }

    /// Runs `f` on the UI thread with the window and the controller, if both are still there.
    fn post(&self, f: impl FnOnce(&AppWindow, &Arc<Mutex<Ctl>>, &RtHandle) + Send + 'static) {
        let ctl = Weak::clone(&self.ctl);
        let rt = self.rt.clone();
        let _ = self.app.upgrade_in_event_loop(move |app| {
            if let Some(ctl) = ctl.upgrade() {
                f(&app, &ctl, &rt);
            }
        });
    }
}

impl ConnectUi for BridgeConnectUi {
    fn ask_pairing(&self, id: PairingId, label: String, reply: PairingReply) {
        self.post(move |app, ctl, rt| {
            let followups = AppController::guard(ctl).open_pairing(id, label, reply);
            AppController::run_followups(ctl, rt, followups);
            tray::show_and_activate(app, ctl);
        });
    }

    fn close_pairing(&self, id: PairingId) {
        self.post(move |app, ctl, _| {
            let mut c = AppController::guard(ctl);
            c.close_pairing(id);
            render(app, &c);
        });
    }

    fn show_app(&self) {
        self.post(|app, ctl, _| tray::show_and_activate(app, ctl));
    }

    fn open_entry(&self, vault: VaultId, entry: EntryId) {
        self.post(move |app, ctl, rt| {
            let followups = AppController::guard(ctl).open_entry(vault, entry);
            AppController::run_followups(ctl, rt, followups);
            tray::show_and_activate(app, ctl);
        });
    }
}

/// The callbacks of the pairing dialog: a click on a vault's check box (its key, the vault id
/// in hex; one that does not parse does nothing), "Allow", and "Don't Allow" (also Escape). And
/// those of Settings › Connected apps: a click on a vault's check box of a browser (the browser's
/// id and the vault's id, in hex) and "Remove…" (the browser's id); ids that do not parse do
/// nothing. Each calls its controller method, then renders. Generic over the transport, so the
/// snapshot harness installs these same handlers on its controller.
pub fn install_connect_callbacks<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    rt: &RtHandle,
) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    let state = app.global::<PairingState>();
    state.on_toggle({
        let link = link.clone();
        move |key| {
            if let Ok(vault) = VaultId::from_hex(&key) {
                link.call(|ctl, _| AppController::guard(ctl).toggle_pairing_vault(vault));
            }
        }
    });
    state.on_allow({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).answer_pairing(true))
    });
    state.on_deny({
        let link = link.clone();
        move || link.call(|ctl, _| AppController::guard(ctl).answer_pairing(false))
    });

    let settings = app.global::<SettingsState>();
    settings.on_toggle_app_vault({
        let link = link.clone();
        move |client, vault| {
            if let (Some(client), Ok(vault)) =
                (ClientId::from_hex(&client), VaultId::from_hex(&vault))
            {
                link.call(|ctl, rt| AppController::toggle_client_vault(ctl, rt, client, vault));
            }
        }
    });
    settings.on_remove_app(move |client| {
        if let Some(client) = ClientId::from_hex(&client) {
            link.call(|ctl, _| AppController::guard(ctl).remove_client_prompt(client));
        }
    });
}

/// The pairing dialog; `None` closes it. The vault rows change in place ([`update_in_place`]).
/// Public for the snapshot tests.
pub fn render_pairing(app: &AppWindow, vm: Option<&PairingVm>) {
    let state = app.global::<PairingState>();
    state.set_open(vm.is_some());
    state.set_title(vm.map_or("", |v| v.title.as_str()).into());
    state.set_text(vm.map_or("", |v| v.text.as_str()).into());
    let vaults = vm.map_or_else(Vec::new, |v| {
        v.vaults
            .iter()
            .map(|(id, name, ticked)| PairingVault {
                key: id.to_hex().into(),
                name: name.as_str().into(),
                ticked: *ticked,
            })
            .collect()
    });
    // With the same vaults in the same order (a tick, a new dialog in place of the open one), the
    // rows change in place.
    if let Some(rows) = update_in_place(&state.get_vaults(), vaults, |v| v.key.clone()) {
        state.set_vaults(rows);
    }
}

/// Settings › Connected apps (design §8); `None` empties it. Each browser is a head row (its
/// label, "Remove…") and a row per vault (its check box), keyed by the ids: with the same
/// browsers and vaults (a tick, a read), the rows change in place ([`update_in_place`]), so a
/// check box that has the keyboard keeps it after Space.
pub(super) fn render_connected_apps(app: &AppWindow, vm: Option<&ConnectedAppsVm>) {
    let state = app.global::<SettingsState>();
    state.set_apps_message(vm.map_or("", |v| v.message.as_str()).into());
    let mut rows = Vec::new();
    for client in vm.iter().flat_map(|v| &v.rows) {
        let key: SharedString = client.id.to_hex().into();
        rows.push(ConnectedAppRow {
            client: key.clone(),
            vault: SharedString::new(),
            text: client.label.as_str().into(),
            ticked: false,
            heading: true,
        });
        rows.extend(
            client
                .vaults
                .iter()
                .map(|(id, name, ticked)| ConnectedAppRow {
                    client: key.clone(),
                    vault: id.to_hex().into(),
                    text: name.as_str().into(),
                    ticked: *ticked,
                    heading: false,
                }),
        );
    }
    let key = |row: &ConnectedAppRow| (row.client.clone(), row.vault.clone());
    if let Some(rows) = update_in_place(&state.get_apps(), rows, key) {
        state.set_apps(rows);
    }
}
