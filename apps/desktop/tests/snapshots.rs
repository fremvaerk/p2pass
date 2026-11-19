//! Headless snapshot tests (R5). `harness = false`: one process sets the Slint platform once,
//! then runs every case in turn.
//!
//! The platform is headless (no winit, no WindowServer): a `MinimalSoftwareWindow` with the
//! software renderer at scale factor 2, so a 1100×700 window gives a 2200×1400 snapshot. The
//! goldens show layout, not the Skia pixels of the app: the software renderer draws no
//! `drop-shadow` and clips rounded rectangles as plain rectangles. Cases set properties
//! directly; nothing here uses `invoke_from_event_loop`.
//!
//! Rule (R19): a snapshot passes when at most 100 pixels differ from the golden by more than 8
//! in a channel. The renderer and the test clock make the drawing the same on every run on one
//! machine, so a small absolute budget sees a lost icon, badge or short label. The goldens
//! belong to this Mac: text comes from the system fonts, so after a macOS (font) update
//! regenerate them with `P2PASS_UPDATE_SNAPSHOTS=1` and look at the new PNGs.
//!
//! `P2PASS_UPDATE_SNAPSHOTS=1 cargo test -p p2pass-desktop --test snapshots` rewrites the
//! goldens in `tests/snapshots/`. A failed case writes what it drew and a diff (differing pixels
//! red) to `$CARGO_TARGET_TMPDIR/snapshots/`. The libtest options apply: case-name filters,
//! `--exact`, `--skip <name>`, `--list`; the options that take a value (`--test-threads`,
//! `--logfile`, `--format`, `--color`, `--shuffle-seed`, `-Z`, also joined as `-Z<value>`) are
//! read and ignored, and so are
//! the other libtest flags (`--nocapture`, `--quiet`, …). As in libtest (R21), filters that select
//! no case print "0 passed; N filtered out" and pass (`cargo test -p p2pass-desktop <name of a
//! controller test>` runs this binary too); an unknown option, or a run with no case at all,
//! fails.
//!
//! Besides the snapshots, the checks of `PasswordField` run here (R8, spec §12 D8): the element
//! search of `i-slint-backend-testing` (it needs the debug info that `build.rs` turns on in debug
//! builds) and key events typed into the headless window.

use std::cell::RefCell;
use std::fs::File;
use std::future::Future;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementRoot};
use p2pass_core::keystore::MemoryKeyStore;
use p2pass_core::transport::mem::MemNetwork;
use p2pass_core::transport::mem::MemTransport;
use p2pass_desktop::bridge;
use p2pass_desktop::connect::{PairingId, PairingReply};
use p2pass_desktop::controller::{
    AppController, AutoLockChoice, Banner, BannerAction, ClientRowVm, ConfirmVm, ConnectedAppsVm,
    CreateVaultForm, DetailVm, DeviceRowVm, EditForm, EntryDetail, EntryRow, FieldRow,
    FieldValueForm, FolderChoice, FolderSheetVm, Followup, GeneralState, GeneralVm,
    GeneratorOptions, GeneratorState, InviteSheet, InviteState as Invite, InviteVm, JoinConfirmVm,
    JoinVm, KindForm, LoginForm, MainVm, Modal, MoveSheet, MoveSheetVm, MoveTarget, NoticeVm,
    OnlineCheck, Page as CtlPage, PairingVm, PasswordProblem, PasswordState, RowKey, ScanCamera,
    ScanHandle, ScanState, SecretFieldForm, SecretForm, SettingsSection, SettingsSheet, SettingsVm,
    SidebarRow, SyncDetailsRead, SyncDetailsSheet, SyncDetailsVm, SyncDeviceRowVm, SyncShown,
    TotpVm, VaultMembers, VaultStatusVm, VaultView,
};
use p2pass_desktop::core_api::{
    BiometricStatus, Card, ClientId, ClientKind, Clock, Core, CoreConfig, CoreEvent, Diagnostics,
    Entry, EntryBody, EntryId, EntrySummary, Folder, FolderSummary, JoinRequestId, KdfParams,
    KeyStore, Kind, Login, MemberInfo, Node, PeerId, Sas, Secret, SecretField, SecretValue,
    VaultId, VaultSummary, code,
};
use p2pass_desktop::platform::camera::{CameraAccess, StartError};
use p2pass_desktop::platform::clipboard::{Clipboard as CopyClipboard, MemoryClipboard};
use p2pass_desktop::runtime::{Rt, UiPost};
use p2pass_desktop::{
    AppWindow, DetailState, EditState, InviteState, JoinConfirmState, JoinState, MainState, Page,
    PairingState, SecretEditState, Session, SettingsState, SyncDetailsState, Theme,
};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{
    Clipboard, Key, Platform, PlatformError, PointerEventButton, WindowAdapter, WindowEvent,
};
use slint::{
    ComponentHandle, DataTransfer, LogicalPosition, Model, Rgb8Pixel, Rgba8Pixel,
    SharedPixelBuffer, SharedString,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// Logical window size and scale: the snapshot is 2200×1400 pixels.
const WIDTH: f32 = 1100.0;
const HEIGHT: f32 = 700.0;
const SCALE: f32 = 2.0;
/// A pixel differs when a channel differs by more than this.
const CHANNEL_TOLERANCE: u8 = 8;
/// A snapshot passes when at most this many pixels differ (R19).
const MAX_DIFFERING_PIXELS: usize = 100;

/// The animation clock of the headless platform, in ms. Before each snapshot it moves on by
/// `SETTLE`, so animations and timers have ended and every run draws the same frame.
static CLOCK_MS: AtomicU64 = AtomicU64::new(0);
const SETTLE: Duration = Duration::from_secs(60);

/// The blink cycle of the text cursor, in ms; 0 is no blink. A field reads it when it takes the
/// focus.
static CURSOR_CYCLE_MS: AtomicU64 = AtomicU64::new(0);

/// The clipboard of the headless platform: what a copy or a cut put there.
static CLIPBOARD: Mutex<Option<String>> = Mutex::new(None);

struct Headless;

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
    }

    fn duration_since_start(&self) -> Duration {
        Duration::from_millis(CLOCK_MS.load(Ordering::Relaxed))
    }

    /// No blink: a focused field draws its text cursor in every snapshot, whatever the clock.
    /// `text_cursor_is_visible` turns the blink on for its own window.
    fn cursor_flash_cycle(&self) -> Duration {
        Duration::from_millis(CURSOR_CYCLE_MS.load(Ordering::Relaxed))
    }

    fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
        if clipboard == Clipboard::DefaultClipboard {
            *clipboard_slot() = Some(text.to_owned());
        }
    }

    fn clipboard_text(&self, clipboard: Clipboard) -> Option<String> {
        (clipboard == Clipboard::DefaultClipboard)
            .then(|| clipboard_slot().clone())
            .flatten()
    }
}

fn clipboard_slot() -> std::sync::MutexGuard<'static, Option<String>> {
    CLIPBOARD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn main() {
    let options = Options::parse(std::env::args().skip(1)).unwrap_or_else(|e| {
        eprintln!("snapshots: {e}");
        std::process::exit(2);
    });
    if options.help {
        println!("snapshots [FILTER…] [--exact] [--skip FILTER] [--list] (libtest options)");
        return;
    }
    OPTIONS.set(options).expect("options are set once");
    slint::platform::set_platform(Box::new(Headless)).expect("the Slint platform is set once");

    snapshot("onboarding", |app| app.set_page(Page::Onboarding));
    snapshot("lock", |app| app.set_page(Page::Lock));
    snapshot("lock-wrong-password", |app| {
        app.set_page(Page::Lock);
        app.set_lock_error("Wrong password".into());
    });
    // A toast with no field error (review m4): in the message row, the field border stays grey.
    snapshot("lock-toast", |app| {
        app.set_page(Page::Lock);
        app.set_toast("Something went wrong. Try again.".into());
    });
    // Task 12: "Unlock with Touch ID" under the Unlock button.
    snapshot("lock-touch-id", |app| {
        app.set_page(Page::Lock);
        app.set_touch_id(true);
    });
    // The concealment itself (review m2): `hunter2` typed, drawn as seven dots.
    snapshot_with(
        "lock-typed-concealed",
        |app| app.set_page(Page::Lock),
        |app| {
            click(app, &one_field(app, "Master password")?);
            type_text(app, SECRET);
            Ok(())
        },
    );

    // Task 5: the main window.
    snapshot("main-empty", |app| show_main(app, &empty_vm()));
    snapshot("main-two-vaults", |app| show_main(app, &two_vaults_vm()));
    snapshot("main-paused", |app| show_main(app, &paused_vm()));
    snapshot("main-relay-on", |app| show_main(app, &relay_on_vm()));
    snapshot("main-forked", |app| show_main(app, &forked_vm()));
    snapshot("main-lan-blocked", |app| show_main(app, &lan_blocked_vm()));
    snapshot("main-diagnostics", |app| show_main(app, &diagnostics_vm()));
    // The name dialog over the empty window, with the message of a refused name.
    snapshot("main-create-vault", |app| {
        show_main(
            app,
            &MainVm {
                create_vault: Some(CreateVaultForm {
                    error: Some("This name is too long (513 of 512 bytes).".into()),
                    busy: false,
                }),
                ..empty_vm()
            },
        )
    });
    // Review Focus 5: 512-byte names, emoji and right-to-left text elide; rows keep their
    // height and nothing overlaps.
    snapshot("long_names_elide", |app| show_main(app, &long_names_vm()));

    // Task 6: the detail pane and the edit form.
    snapshot("detail-login", |app| {
        show_main(app, &with_detail(4, login_detail()))
    });
    // Task 8 (C12): the detail at the minimum window; the header buttons go under the title.
    snapshot_sized("detail-login-narrow", 860.0, 520.0, |app| {
        show_main(app, &with_detail(4, login_detail_movable()))
    });
    snapshot("detail-login-revealed", |app| {
        show_main(app, &with_detail(4, login_detail()));
        bridge::render_revealed(app, Some(("password", REVEALED)));
    });
    snapshot("edit-login-generator", |app| {
        show_main(app, &with_detail(4, login_detail()));
        bridge::render_edit(app, Some(&login_form_with_generator()), None, None);
        // Task 8: the Folder picker shows the item's folder.
        bridge::render_folder_picker(app, &personal_folders(), 1);
    });
    // Task 10: the form scrolled to its end: the teal check boxes, the card and "Use".
    snapshot_with(
        "edit-login-generator-end",
        |app| {
            show_main(app, &with_detail(4, login_detail()));
            bridge::render_edit(app, Some(&login_form_with_generator()), None, None);
        },
        |app| {
            scroll_form_down(app);
            Ok(())
        },
    );
    // Task 9: the same form with the generator closed: the 34×34 "Generate…" icon button.
    snapshot("edit-login", |app| {
        show_main(app, &with_detail(4, login_detail()));
        let mut form = login_form_with_generator();
        form.generator = None;
        bridge::render_edit(app, Some(&form), None, None);
        bridge::render_folder_picker(app, &personal_folders(), 1);
    });
    // Final review F1: the Card and Identity forms at the minimum window; the rows stack.
    // The Card form scrolled to its end, where the stacked Expiry and Security code are; the
    // Identity form from its top, where its three names are.
    for (name, identity) in [("edit-card-narrow", false), ("edit-identity-narrow", true)] {
        snapshot_checked(
            name,
            860.0,
            520.0,
            |app| {
                let vm = if identity {
                    identity_vm()
                } else {
                    with_detail(2, card_detail())
                };
                show_card_or_identity_form(app, &vm, identity);
            },
            |app| {
                if !identity {
                    scroll_form_down(app);
                }
                Ok(())
            },
            |_, _| Ok(()),
        );
    }
    snapshot("detail-card", |app| {
        show_main(app, &with_detail(2, card_detail()))
    });
    snapshot("detail-identity", |app| show_main(app, &identity_vm()));
    snapshot("detail-lost-version", |app| {
        show_main(app, &lost_version_vm())
    });
    snapshot("delete-confirm", |app| {
        show_main(
            app,
            &MainVm {
                confirm: Some(ConfirmVm {
                    title: "Delete item".into(),
                    text: "Delete “GitHub”? It is deleted on every device that has this vault, \
                           and it cannot be restored."
                        .into(),
                    confirm: "Delete".into(),
                    cancel: "Cancel".into(),
                }),
                ..with_detail(4, login_detail())
            },
        )
    });

    // Task 7: the Secret kind (ADR 0023): a concealed text, a plain text, a file, the notes and
    // the confirm flag; the meter, and the global message over the limit (Save disabled).
    snapshot("secret-detail", |app| {
        show_main(app, &with_detail(3, secret_detail()))
    });
    snapshot("secret-edit", |app| {
        show_main(app, &with_detail(3, secret_detail()));
        show_secret_form(app, &secret_edit_form(1_234, Vec::new()));
    });
    // C12: the minimum window; the field rows wrap their controls under the name.
    snapshot_sized("secret-edit-narrow", 860.0, 520.0, |app| {
        show_main(app, &with_detail(3, secret_detail()));
        show_secret_form(app, &secret_edit_form(1_234, Vec::new()));
    });
    // Scrolled to the end of the form: the notes and the confirm toggle over the message.
    snapshot_with(
        "secret-edit-over-limit",
        |app| {
            show_main(app, &with_detail(3, secret_detail()));
            show_secret_form(
                app,
                &secret_edit_form(
                    70_123,
                    vec!["This item is too large (70,123 of 65,536 bytes).".into()],
                ),
            );
        },
        |app| {
            scroll_form_down(app);
            Ok(())
        },
    );

    // Task 8: folders (a folder row selected, the pointer over another, which shows its menu
    // button instead of its count), the target picker of "Move to vault…", and its confirmation.
    snapshot_with(
        "sidebar-folders",
        |app| show_main(app, &folders_vm()),
        |app| {
            hover(app, &sidebar_row_element(app, "Finance")?);
            Ok(())
        },
    );
    snapshot("move-to-vault-dialog", |app| {
        show_main(
            app,
            &MainVm {
                move_sheet: Some(MoveSheetVm {
                    text: "Move “GitHub” to:".into(),
                    targets: vec![
                        MoveTarget {
                            vault: vault_id(2),
                            label: "Work".into(),
                        },
                        MoveTarget {
                            vault: vault_id(3),
                            label: "Family".into(),
                        },
                    ],
                }),
                ..move_vm()
            },
        )
    });
    snapshot("move-to-vault-confirm", |app| {
        show_main(
            app,
            &MainVm {
                confirm: Some(ConfirmVm {
                    title: "Move to vault".into(),
                    text: MOVE_TEXT.into(),
                    confirm: "Move".into(),
                    cancel: "Cancel".into(),
                }),
                ..move_vm()
            },
        )
    });

    // Task 9: the invite sheet (a fixed code at a fixed time: the QR code and the countdown are
    // the same on every run), a join request over an open edit form, a join that waits for the
    // other Mac, and Settings → Devices.
    snapshot("invite-sheet", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_invite(app, Some(&invite_vm()));
    });
    snapshot("join-confirm", |app| {
        show_main(app, &with_detail(4, login_detail()));
        bridge::render_edit(app, Some(&login_form_with_generator()), None, None);
        bridge::render_folder_picker(app, &personal_folders(), 1);
        bridge::render_join_confirm(app, Some(&join_confirm_vm()), None);
    });
    snapshot("join-relay-consent", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_join(app, Some(&join_relay_consent_vm()));
    });
    snapshot("join-confirm-relayed", |app| {
        show_main(app, &with_detail(4, login_detail()));
        bridge::render_join_confirm(app, Some(&join_confirm_relayed_vm()), None);
    });
    snapshot("join-waiting", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_join(app, Some(&join_waiting_vm()));
    });
    // Task 10: the join sheet's "Scan QR code" with a fixed preview frame, and the paste view
    // with the text of a camera that is off (R110).
    snapshot_checked(
        "join-scan",
        WIDTH,
        HEIGHT,
        |app| {
            show_main(app, &two_vaults_vm());
            bridge::render_join(app, Some(&join_scan_vm(true, CAMERA_RUNNING)));
            bridge::render_preview(app, preview_frame());
        },
        |_| Ok(()),
        preview_shows_the_qr_code,
    );
    snapshot("join-camera-off", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_join(app, Some(&join_scan_vm(false, CAMERA_OFF)));
    });
    snapshot("settings-devices", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_settings(app, Some(&settings_vm()));
    });
    // Sync details design §5 (Review Focus 4): the sheet with two other devices, one with a
    // 512-byte name that elides.
    snapshot("sync_details_sheet", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_sync_details(app, Some(&sync_details_vm()));
    });
    // Task 11: Settings → General, with the message of a failed set under the picker and
    // "Wrong password" under the current password. Task 12: the Touch ID switch, on.
    snapshot("settings-general", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_settings(
            app,
            Some(&general_vm(GeneralVm {
                save_error: SAVE_FAILED.into(),
                current_error: "Wrong password".into(),
                touch_id_on: true,
                touch_id_enabled: true,
                ..auto_lock_vm()
            })),
        );
    });
    // Task 12 (R146): no Touch ID on this Mac: the switch off and disabled, its line, and the
    // text of a failed change. The menu bar setting: off, with the text of a failed set.
    snapshot("settings-general-no-touch-id", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_settings(
            app,
            Some(&general_vm(GeneralVm {
                touch_id_line: "Touch ID is not available on this Mac.".into(),
                touch_id_error: "Could not change Touch ID. Try again.".into(),
                keep_running_on: false,
                keep_running_error: SAVE_FAILED.into(),
                ..auto_lock_vm()
            })),
        );
    });
    // Task 12 (R145): the offer after the setup, in front of the main window.
    snapshot("touch-id-offer", |app| {
        show_main(
            app,
            &MainVm {
                confirm: Some(ConfirmVm {
                    title: "Use Touch ID to unlock".into(),
                    text: "Unlock p2pass with your fingerprint instead of the master password. \
                           After the Mac restarts, p2pass asks for the master password, then \
                           offers Touch ID again."
                        .into(),
                    confirm: "Use Touch ID".into(),
                    cancel: "Not Now".into(),
                }),
                ..two_vaults_vm()
            },
        )
    });

    // Browser extension design 2026-11-19 §8: the pairing dialog of a browser over the main
    // window, one of two vaults ticked.
    snapshot("pairing_modal", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_pairing(app, Some(&pairing_vm()));
    });
    // Browser extension Task 10 (design §8): Settings › Connected apps with two browsers, each
    // with its vaults.
    snapshot("settings_connected_apps", |app| {
        show_main(app, &two_vaults_vm());
        bridge::render_settings(app, Some(&connected_apps_vm()));
    });
    // Browser extension Task 11 (design G7, §8): the Login detail with the previous password
    // under the password, masked, with Show, Copy and the line of its change.
    snapshot("detail_previous_password", |app| {
        show_main(app, &with_detail(4, previous_password_detail()))
    });

    check("comparison_self_test", comparison_self_test);
    check(
        "password_field_hides_text_from_accessibility",
        password_field_hides_text_from_accessibility,
    );
    check(
        "narrow_detail_keeps_its_buttons_in_the_pane",
        narrow_detail_keeps_its_buttons_in_the_pane,
    );
    check(
        "detail_values_follow_the_window_width",
        detail_values_follow_the_window_width,
    );
    check(
        "detail_copy_show_hide_stay_out_of_the_tab_order",
        detail_copy_show_hide_stay_out_of_the_tab_order,
    );
    check(
        "detail_buttons_keep_the_keyboard_across_the_breakpoint",
        detail_buttons_keep_the_keyboard_across_the_breakpoint,
    );
    check("text_cursor_is_visible", text_cursor_is_visible);
    check("password_field_refuses_copy", password_field_refuses_copy);
    check(
        "password_field_refuses_undo_and_redo",
        password_field_refuses_undo_and_redo,
    );
    check(
        "password_field_clears_on_new_session",
        password_field_clears_on_new_session,
    );
    check(
        "text_inputs_forget_their_history_on_new_session",
        text_inputs_forget_their_history_on_new_session,
    );
    check("command_k_focuses_search", command_k_focuses_search);
    check("toolbar_keeps_the_tab_order", toolbar_keeps_the_tab_order);
    check(
        "relay_switch_comes_before_about_sync",
        relay_switch_comes_before_about_sync,
    );
    check("main_state_clears_on_lock", main_state_clears_on_lock);
    check("sheets_close_on_escape", sheets_close_on_escape);
    check(
        "create_vault_cancel_waits_for_the_create",
        create_vault_cancel_waits_for_the_create,
    );
    check("search_edit_survives_render", search_edit_survives_render);
    check(
        "detail_and_edit_clear_on_lock",
        detail_and_edit_clear_on_lock,
    );
    check("select_keeps_entries_model", select_keeps_entries_model);
    check("generator_use_fills_password", generator_use_fills_password);
    check(
        "generator_keeps_the_tab_order",
        generator_keeps_the_tab_order,
    );
    check(
        "generator_slider_maps_pointer_like_cupertino",
        generator_slider_maps_pointer_like_cupertino,
    );
    check(
        "narrow_generator_keeps_its_row_in_the_card",
        narrow_generator_keeps_its_row_in_the_card,
    );
    check(
        "edit_form_keeps_typing_across_renders",
        edit_form_keeps_typing_across_renders,
    );
    check(
        "actions_reach_their_callbacks",
        actions_reach_their_callbacks,
    );
    check(
        "edit_fields_clear_on_new_session",
        edit_fields_clear_on_new_session,
    );
    check(
        "form_hides_the_detail_secrets",
        form_hides_the_detail_secrets,
    );
    check("bytes_never_reach_the_window", bytes_never_reach_the_window);
    check(
        "secret_actions_reach_their_callbacks",
        secret_actions_reach_their_callbacks,
    );
    check(
        "edit_form_keeps_the_tab_order_of_its_icon_buttons",
        edit_form_keeps_the_tab_order_of_its_icon_buttons,
    );
    check(
        "narrow_secret_form_keeps_its_controls_in_the_pane",
        narrow_secret_form_keeps_its_controls_in_the_pane,
    );
    check(
        "shown_multiline_value_scrolls_to_its_cursor",
        shown_multiline_value_scrolls_to_its_cursor,
    );
    check(
        "drop_on_folder_through_callbacks",
        drop_on_folder_through_callbacks,
    );
    check("folder_sheets_clear_on_lock", folder_sheets_clear_on_lock);
    check(
        "folder_actions_reach_their_callbacks",
        folder_actions_reach_their_callbacks,
    );
    check(
        "popups_work_with_the_keyboard",
        popups_work_with_the_keyboard,
    );
    check(
        "long_names_keep_sheet_buttons_in_the_window",
        long_names_keep_sheet_buttons_in_the_window,
    );
    check(
        "long_join_names_shrink_together",
        long_join_names_shrink_together,
    );
    check(
        "generator_heading_is_not_announced",
        generator_heading_is_not_announced,
    );
    check(
        "narrow_card_and_identity_forms_keep_their_inputs_in_the_pane",
        narrow_card_and_identity_forms_keep_their_inputs_in_the_pane,
    );
    check(
        "move_picker_gives_the_focus_back",
        move_picker_gives_the_focus_back,
    );
    check("pairing_sheets_clear_on_lock", pairing_sheets_clear_on_lock);
    check("join_field_refuses_copy", join_field_refuses_copy);
    check("joined_name_elides", joined_name_elides);
    check(
        "settings_fits_the_smallest_window",
        settings_fits_the_smallest_window,
    );
    check(
        "settings_general_fits_the_default_window",
        settings_general_fits_the_default_window,
    );
    check(
        "devices_vault_head_is_one_accessible_node",
        devices_vault_head_is_one_accessible_node,
    );
    check(
        "long_rtl_vault_name_stays_in_the_settings_content",
        long_rtl_vault_name_stays_in_the_settings_content,
    );
    check(
        "invite_code_box_keeps_the_sheet_in_the_window",
        invite_code_box_keeps_the_sheet_in_the_window,
    );
    check(
        "join_requests_keep_the_keyboard",
        join_requests_keep_the_keyboard,
    );
    check(
        "openers_yield_to_a_join_request",
        openers_yield_to_a_join_request,
    );
    check(
        "pairing_actions_reach_their_callbacks",
        pairing_actions_reach_their_callbacks,
    );
    check("scan_preview_clears_on_lock", scan_preview_clears_on_lock);
    check(
        "scan_changes_keep_the_keyboard_with_a_join_request",
        scan_changes_keep_the_keyboard_with_a_join_request,
    );
    check(
        "quit_stops_a_camera_that_starts_late",
        quit_stops_a_camera_that_starts_late,
    );
    check(
        "quit_stops_a_started_camera_in_a_queued_completion",
        quit_stops_a_started_camera_in_a_queued_completion,
    );
    check(
        "the_switch_action_keeps_escape_for_the_sheet",
        the_switch_action_keeps_escape_for_the_sheet,
    );
    check(
        "escape_cancels_a_scanned_join",
        escape_cancels_a_scanned_join,
    );
    check(
        "menu_actions_reach_their_callbacks",
        menu_actions_reach_their_callbacks,
    );
    check(
        "auto_lock_picker_works_with_the_keyboard",
        auto_lock_picker_works_with_the_keyboard,
    );
    check(
        "change_password_fields_reach_the_callback_and_clear",
        change_password_fields_reach_the_callback_and_clear,
    );
    check("sheets_keep_tab_inside", sheets_keep_tab_inside);
    check(
        "tab_reversals_stay_in_the_sheet",
        tab_reversals_stay_in_the_sheet,
    );
    check(
        "the_form_takes_the_keyboard_after_a_join_request",
        the_form_takes_the_keyboard_after_a_join_request,
    );
    check(
        "the_sleep_hook_locks_at_once_on_the_main_thread",
        the_sleep_hook_locks_at_once_on_the_main_thread,
    );
    check("a_due_lock_opens_no_panel", a_due_lock_opens_no_panel);
    check(
        "theme_text_pairs_keep_contrast",
        theme_text_pairs_keep_contrast,
    );
    check(
        "an_activation_of_a_shown_window_runs_the_idle_check",
        an_activation_of_a_shown_window_runs_the_idle_check,
    );
    check(
        "touch_id_state_clears_on_lock",
        touch_id_state_clears_on_lock,
    );
    check(
        "touch_id_controls_reach_their_callbacks",
        touch_id_controls_reach_their_callbacks,
    );
    check(
        "lock_keeps_the_tab_order_and_the_field_focus",
        lock_keeps_the_tab_order_and_the_field_focus,
    );
    check(
        "keep_running_switch_reaches_its_callback",
        keep_running_switch_reaches_its_callback,
    );
    check(
        "pairing_dialog_reaches_the_controller",
        pairing_dialog_reaches_the_controller,
    );
    check(
        "connected_apps_reach_the_controller",
        connected_apps_reach_the_controller,
    );
    check(
        "connected_apps_long_names_stay_in_the_card",
        connected_apps_long_names_stay_in_the_card,
    );
    finish();
}

/// R19: the comparison sees a lost element of `lock-light`. Changed in the restyle: the
/// wordmark (text over an accent bar) is gone, the lock screen now has the logo (an accent
/// square with two rings) over the title "p2pass is locked". The check recolours the logo's
/// accent pixels and removes the title's pixels. The background is the golden's pixel (0, 0), so
/// a new lock background does not break it. The recolour keeps to the logo's rows: the Unlock
/// button below has the accent colour too.
fn comparison_self_test() -> Result<String, String> {
    let (width, height, golden) = read_png(&golden_path("lock-light"))?;
    let accent = [0x0E, 0x7C, 0x66];
    let near = |px: &[u8; 4], rgb: [u8; 3]| {
        px.iter()
            .zip(rgb)
            .all(|(a, b)| a.abs_diff(b) <= CHANNEL_TOLERANCE)
    };
    let has_accent = |line: &[u8]| line.as_chunks::<4>().0.iter().any(|px| near(px, accent));

    // 1. The golden differs from itself in no pixel.
    let same = differing_pixels(&golden, &golden);
    if same != 0 {
        return Err(format!("the golden differs from itself in {same} pixels"));
    }

    // 2. The background is the pixel (0, 0); the logo is the first run of rows with an accent
    // pixel.
    let row = width as usize * 4;
    let background = [golden[0], golden[1], golden[2]];
    let Some(logo_top) = golden.chunks(row).position(has_accent) else {
        return Err("the golden has no logo".into());
    };
    let logo_rows = golden[logo_top * row..]
        .chunks(row)
        .take_while(|line| has_accent(line))
        .count();
    let logo_end = logo_top + logo_rows;

    // 3. The logo's accent pixels recoloured: the comparison sees it.
    let mut recoloured = golden.clone();
    let mut accent_pixels = 0;
    for px in recoloured[logo_top * row..logo_end * row]
        .as_chunks_mut::<4>()
        .0
    {
        if near(px, accent) {
            px[..3].copy_from_slice(&[0xFF, 0x00, 0x00]);
            accent_pixels += 1;
        }
    }
    let logo = differing_pixels(&golden, &recoloured);
    if accent_pixels <= MAX_DIFFERING_PIXELS || logo <= MAX_DIFFERING_PIXELS {
        return Err(format!(
            "a recoloured logo ({accent_pixels} pixels) passes: {logo} differ"
        ));
    }

    // 4. The title is the first run of rows under the logo with a pixel that is not the
    // background; those rows set to the background: the comparison sees it.
    let not_background = |line: &[u8]| {
        line.as_chunks::<4>()
            .0
            .iter()
            .any(|px| !near(px, background))
    };
    let below = &golden[logo_end * row..];
    let Some(gap) = below.chunks(row).position(not_background) else {
        return Err("the golden has no title under the logo".into());
    };
    let title_top = logo_end + gap;
    let title_rows = golden[title_top * row..]
        .chunks(row)
        .take_while(|line| not_background(line))
        .count();
    let mut no_title = golden.clone();
    for px in no_title[title_top * row..(title_top + title_rows) * row]
        .as_chunks_mut::<4>()
        .0
    {
        px[..3].copy_from_slice(&background);
    }
    let title = differing_pixels(&golden, &no_title);
    if title <= MAX_DIFFERING_PIXELS {
        return Err(format!("a removed title passes: {title} differ"));
    }

    // 5. The note.
    Ok(format!(
        " ({width}x{height} golden: recoloured logo {logo} pixels in rows {logo_top}..{logo_end}, \
         removed title {title} pixels in rows {title_top}..{} > {MAX_DIFFERING_PIXELS})",
        title_top + title_rows
    ))
}

// ------------------------------------------------------------------------ main window

/// Shows the main window with `vm`, through the bridge's own mapping (`bridge::render_main`).
fn show_main(app: &AppWindow, vm: &MainVm) {
    app.set_page(Page::Main);
    bridge::render_main(app, vm);
}

/// Fixed ids: they are keys only, nothing draws them.
fn vault_id(n: u8) -> VaultId {
    VaultId([n; 32])
}

fn entry_id(n: u8) -> EntryId {
    EntryId([n; 16])
}

fn row(key: RowKey, label: &str, count: usize, depth: u8) -> SidebarRow {
    SidebarRow {
        key,
        label: label.into(),
        count,
        depth,
        leaving: false,
    }
}

/// The "Kinds" section with these counts (Logins, Passkeys, Cards, Identities, SSH keys,
/// Secrets).
fn kinds(counts: [usize; 6]) -> Vec<SidebarRow> {
    let kinds = [
        (Kind::Login, "Logins"),
        (Kind::Passkey, "Passkeys"),
        (Kind::Card, "Cards"),
        (Kind::Identity, "Identities"),
        (Kind::SshKey, "SSH keys"),
        (Kind::Secret, "Secrets"),
    ];
    kinds
        .into_iter()
        .zip(counts)
        .map(|((kind, label), count)| row(RowKey::Kind(kind), label, count, 0))
        .collect()
}

fn entry(vault: VaultId, n: u8, kind: Kind, title: &str, subtitle: &str) -> EntryRow {
    EntryRow {
        vault,
        id: entry_id(n),
        kind,
        title: title.into(),
        subtitle: subtitle.into(),
        lost_version: false,
    }
}

fn status(text: &str) -> VaultStatusVm {
    VaultStatusVm {
        devices: None,
        text: text.into(),
        detail: None,
        warning: false,
        in_sync: text == "In sync",
        show_relay_toggle: false,
        allow_relay: false,
    }
}

/// The paused line: `devices`, then the sentence (R39).
fn paused(devices: &str, allow_relay: bool) -> VaultStatusVm {
    VaultStatusVm {
        devices: Some(devices.into()),
        text: "reachable only via relay — sync paused".into(),
        detail: None,
        warning: true,
        in_sync: false,
        show_relay_toggle: true,
        allow_relay,
    }
}

fn warning(vault: Option<&str>, subject: Option<&str>, text: &str) -> Banner {
    Banner {
        vault: vault.map(Into::into),
        subject: subject.map(Into::into),
        text: text.into(),
        action: None,
    }
}

const FORK: &str = "This device identity is in use on two computers. Remove p2pass data on one of \
                    them and pair it again.";

/// Unlocked, no vault yet.
fn empty_vm() -> MainVm {
    MainVm {
        sidebar: kinds([0; 6]),
        selected: Vec::new(),
        searching: false,
        list_title: "No vault".into(),
        list_place: String::new(),
        list_count: String::new(),
        empty_text: "Create a vault to store your items.".into(),
        rows: Vec::new(),
        selected_entry: None,
        status: None,
        banners: Vec::new(),
        create_vault: None,
        detail: None,
        can_create: false,
        auto_lock_line: "Auto-lock after 15 min".into(),
        confirm: None,
        folder_sheet: None,
        move_sheet: None,
    }
}

/// "Personal" (two folders) selected, "Work" below it, in sync.
fn two_vaults_vm() -> MainVm {
    let (personal, work) = (vault_id(1), vault_id(2));
    MainVm {
        sidebar: [
            row(RowKey::Vault(personal), "Personal", 5, 0),
            row(RowKey::Folder(personal, entry_id(10)), "Dev", 2, 1),
            row(RowKey::Folder(personal, entry_id(11)), "Finance", 1, 1),
            row(RowKey::NoFolder(personal), "No folder", 2, 1),
            row(RowKey::Vault(work), "Work", 3, 0),
            row(RowKey::NoFolder(work), "No folder", 3, 1),
        ]
        .into_iter()
        .chain(kinds([2, 1, 1, 0, 0, 1]))
        .collect(),
        selected: vec![RowKey::Vault(personal)],
        searching: false,
        list_title: "Personal".into(),
        list_place: "All items".into(),
        list_count: "5 items".into(),
        empty_text: "No items here.".into(),
        rows: vec![
            entry(personal, 1, Kind::Login, "Bank", "you@example.com"),
            entry(personal, 2, Kind::Card, "Debit card", "Card"),
            entry(
                personal,
                3,
                Kind::Secret,
                "Deploy secrets",
                "env file, keystore",
            ),
            entry(personal, 4, Kind::Login, "GitHub", "your-handle"),
            entry(personal, 5, Kind::Passkey, "Linear", "linear.app"),
        ],
        selected_entry: Some(entry_id(4)),
        status: Some(status("In sync")),
        banners: Vec::new(),
        create_vault: None,
        detail: None,
        can_create: false,
        auto_lock_line: "Auto-lock after 15 min".into(),
        confirm: None,
        folder_sheet: None,
        move_sheet: None,
    }
}

/// `two_vaults_vm` in sync over a relay: the neutral sync strip shows the relay switch.
fn relay_on_vm() -> MainVm {
    MainVm {
        status: Some(VaultStatusVm {
            show_relay_toggle: true,
            allow_relay: true,
            ..status("In sync")
        }),
        ..two_vaults_vm()
    }
}

/// "Work" selected; its other device is reachable only through a relay.
fn paused_vm() -> MainVm {
    let (personal, work) = (vault_id(1), vault_id(2));
    MainVm {
        sidebar: [
            row(RowKey::Vault(personal), "Personal", 5, 0),
            row(RowKey::NoFolder(personal), "No folder", 5, 1),
            row(RowKey::Vault(work), "Work", 2, 0),
            row(RowKey::NoFolder(work), "No folder", 2, 1),
        ]
        .into_iter()
        .chain(kinds([2, 0, 0, 0, 0, 0]))
        .collect(),
        selected: vec![RowKey::Vault(work)],
        searching: false,
        list_title: "Work".into(),
        list_place: "All items".into(),
        list_count: "2 items".into(),
        empty_text: "No items here.".into(),
        rows: vec![
            entry(work, 1, Kind::Login, "AWS console", "you@example.com"),
            entry(work, 2, Kind::Login, "VPN", "ops"),
        ],
        selected_entry: None,
        status: Some(paused("Mac mini", false)),
        banners: Vec::new(),
        create_vault: None,
        detail: None,
        can_create: false,
        auto_lock_line: "Auto-lock after 15 min".into(),
        confirm: None,
        folder_sheet: None,
        move_sheet: None,
    }
}

/// A forked device identity in "Work", and a quarantine in "Personal".
fn forked_vm() -> MainVm {
    MainVm {
        banners: vec![
            warning(
                Some("Personal"),
                None,
                "Some items in Personal could not be read on this device.",
            ),
            warning(Some("Work"), Some("Mac B"), FORK),
        ],
        ..paused_vm_in_sync()
    }
}

/// `paused_vm` with "Work" in sync.
fn paused_vm_in_sync() -> MainVm {
    MainVm {
        status: Some(status("In sync")),
        ..paused_vm()
    }
}

/// The window banner of a blocked Local Network permission.
fn lan_blocked_vm() -> MainVm {
    MainVm {
        banners: vec![Banner {
            vault: None,
            subject: None,
            text: "LAN sync is blocked by macOS settings. Allow p2pass in System Settings → \
                   Privacy & Security → Local Network."
                .into(),
            action: Some(BannerAction::OpenLocalNetworkSettings),
        }],
        ..two_vaults_vm()
    }
}

/// The damage warning, a missing sync key, and the relay reason under "No other device online".
fn diagnostics_vm() -> MainVm {
    MainVm {
        banners: vec![
            warning(
                None,
                None,
                "Some data on this Mac could not be read. Your other devices still hold it.",
            ),
            warning(
                Some("Work"),
                None,
                "Work cannot sync on this Mac: its sync key is missing from the keychain.",
            ),
        ],
        status: Some(VaultStatusVm {
            detail: Some(
                "No relay server is reachable from this network, so devices on other networks \
                 cannot be found. Devices on this network still sync."
                    .into(),
            ),
            ..status("No other device online")
        }),
        ..paused_vm()
    }
}

/// The longest text the core takes (512 bytes) in every name, with emoji and Arabic.
fn long_names_vm() -> MainVm {
    let (arabic, latin) = (vault_id(1), vault_id(2));
    let fit = |unit: &str| -> String {
        let mut text = String::new();
        while text.len() + unit.len() <= 512 {
            text.push_str(unit);
        }
        text
    };
    let arabic_name = fit("خزنة العائلة ");
    let latin_name = fit("A very long vault name ");
    let emoji_folder = fit("🔐 Ordner 📁 ");
    let long_title = fit("Extremely long item title ");
    let device = fit("MacBook Pro of somebody ");
    MainVm {
        sidebar: [
            row(RowKey::Vault(arabic), &arabic_name, 12_345, 0),
            row(RowKey::Folder(arabic, entry_id(10)), &emoji_folder, 999, 1),
            row(RowKey::NoFolder(arabic), "No folder", 11_346, 1),
            row(RowKey::Vault(latin), &latin_name, 3, 0),
            row(RowKey::NoFolder(latin), "No folder", 3, 1),
        ]
        .into_iter()
        .chain(kinds([12_000, 45, 100, 50, 50, 100]))
        .collect(),
        selected: vec![
            RowKey::Folder(arabic, entry_id(10)),
            RowKey::Kind(Kind::Login),
        ],
        searching: false,
        list_title: arabic_name.clone(),
        list_place: emoji_folder.clone(),
        list_count: "Logins · 999 items".into(),
        empty_text: "No items here.".into(),
        rows: vec![
            entry(arabic, 1, Kind::Login, &long_title, &fit("user.name+tag")),
            entry(arabic, 2, Kind::Login, "🏦 Bank 🇩🇰 💳", "🙂"),
            entry(arabic, 3, Kind::Login, &fit("حساب البنك "), &fit("مستخدم ")),
            entry(arabic, 4, Kind::Secret, &fit("密钥 "), &fit("field name, ")),
        ],
        selected_entry: Some(entry_id(1)),
        status: Some(paused(&device, true)),
        // More banners than fit in a third of the window: the area scrolls (R42). The message
        // of a 512-byte vault name wraps and never elides; the name line elides.
        banners: vec![
            Banner {
                action: Some(BannerAction::OpenLocalNetworkSettings),
                ..warning(
                    None,
                    None,
                    "LAN sync is blocked by macOS settings. Allow p2pass in System Settings → \
                     Privacy & Security → Local Network.",
                )
            },
            warning(
                None,
                None,
                "Some data on this Mac could not be read. Your other devices still hold it.",
            ),
            warning(Some(&arabic_name), Some(&device), FORK),
            warning(
                Some(&arabic_name),
                None,
                &format!("Some items in {arabic_name} could not be read on this device."),
            ),
            warning(
                Some(&latin_name),
                None,
                &format!(
                    "{latin_name} cannot sync on this Mac: its sync key is missing from the \
                     keychain."
                ),
            ),
        ],
        create_vault: None,
        detail: None,
        can_create: false,
        auto_lock_line: "Auto-lock after 15 min".into(),
        confirm: None,
        folder_sheet: None,
        move_sheet: None,
    }
}

/// The `UiPost` of the controller in `main_state_clears_on_lock`: nothing is posted there (no
/// load runs), and a post would be dropped.
struct NoPost;

impl UiPost for NoPost {
    fn post(&self, _: Box<dyn FnOnce() + Send>) {}
}

/// R36 (spec §7: a lock drops all entry state): the main window's models live in the `MainState`
/// global, which outlives the page. A real controller fills them through `bridge::render`; after a
/// lock (a new session, page Lock) the same `render` leaves every model empty and every string of
/// the main window blank.
fn main_state_clears_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let core = Core::open(CoreConfig {
        db_path: dir.path().join("p2pass.sqlite3"),
        keystore: KeyStore::Memory(MemoryKeyStore::default()),
        kdf: KdfParams::TEST,
        clock: Clock::System,
        device_name: "Mac A".into(),
    })
    .map_err(|e| e.to_string())?;
    core.setup("correct horse").map_err(|e| e.to_string())?;
    let rt = Rt::start(Arc::new(NoPost));
    let net = MemNetwork::new();
    let node = {
        let _rt = rt.tokio().enter();
        Node::start(core.clone(), net.transport(core.peer_id()))
    };
    let online: OnlineCheck = Arc::new(
        |_: Duration| -> Pin<Box<dyn Future<Output = bool> + Send>> { Box::pin(async { true }) },
    );
    let mut c = AppController::new(node, online);
    // R60 (m8): no harness controller touches the system pasteboard.
    c.set_clipboard(CopyClipboard::Memory(MemoryClipboard::default()));
    if c.ui.page != CtlPage::Main {
        return Err("an unlocked core does not start on the main window".into());
    }

    // A session with entry state: a vault, a folder, an item, a warning.
    let vault = vault_id(1);
    c.ui.vaults = vec![VaultView {
        summary: VaultSummary {
            id: vault,
            name: "Work".into(),
            entry_count: 1,
            quarantined: 1,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: vec![FolderSummary {
            id: entry_id(10),
            name: "Dev".into(),
            entry_count: 1,
        }],
        no_folder: 0,
        others: true,
    }];
    c.ui.selected_vault = Some(vault);
    c.ui.rows = vec![EntrySummary {
        vault,
        id: entry_id(1),
        kind: Kind::Login,
        title: "Bank".into(),
        username: Some("me@example.com".into()),
        urls: Vec::new(),
        rp_id: None,
        folder: Some(entry_id(10)),
        field_names: Vec::new(),
        lost_version: false,
    }];
    c.ui.diagnostics = Some(Diagnostics {
        damaged_entries: 1,
        ..Diagnostics::default()
    });
    c.open_create_vault();

    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let main = app.global::<MainState>();
    let filled = [
        ("vault rows", main.get_vault_rows().row_count()),
        ("entries", main.get_entries().row_count()),
        ("banners", main.get_banners().row_count()),
    ];
    if let Some((what, _)) = filled.iter().find(|(_, n)| *n == 0) {
        return Err(format!("the populated window has no {what}"));
    }

    c.lock();
    bridge::render(&app, &c);
    settle();
    let left: Vec<String> = [
        ("vault rows", main.get_vault_rows().row_count()),
        ("kind rows", main.get_kind_rows().row_count()),
        ("entries", main.get_entries().row_count()),
        ("banners", main.get_banners().row_count()),
    ]
    .into_iter()
    .filter(|(_, n)| *n > 0)
    .map(|(what, n)| format!("{n} {what}"))
    .chain(
        [
            ("list title", main.get_list_title()),
            ("list place", main.get_list_place()),
            ("list count", main.get_list_count()),
            ("selected entry", main.get_selected_entry()),
            ("empty text", main.get_empty_text()),
            ("status text", main.get_status().text),
            ("status detail", main.get_status().detail),
            ("name dialog error", main.get_create_vault_error()),
            ("query", main.get_query()),
        ]
        .into_iter()
        .filter(|(_, text)| !text.is_empty())
        .map(|(what, text)| format!("{what} {text:?}")),
    )
    .chain(main.get_status().shown.then(|| "a status line".to_owned()))
    .chain(
        main.get_create_vault_open()
            .then(|| "an open name dialog".to_owned()),
    )
    .collect();
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !left.is_empty() {
        return Err(format!(
            "after the lock MainState still holds: {}",
            left.join(", ")
        ));
    }
    Ok(" (populated, then a lock: every model empty, every string blank)".into())
}

/// R186 (the R58 shape): while the create of "New vault" runs, its Cancel is disabled (its action
/// calls nothing) and Create says "Creating…"; the idle dialog's Cancel works. Escape still goes
/// to the controller, which keeps the dialog while busy (`cancel_create_vault`).
fn create_vault_cancel_waits_for_the_create() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let main = app.global::<MainState>();
    let cancels = Rc::new(RefCell::new(0));
    main.on_cancel_create_vault({
        let cancels = Rc::clone(&cancels);
        move || *cancels.borrow_mut() += 1
    });
    for busy in [true, false] {
        bridge::render_main(
            &app,
            &MainVm {
                create_vault: Some(CreateVaultForm { error: None, busy }),
                ..two_vaults_vm()
            },
        );
        settle();
        let cancel = one_button(&app, "Cancel")?;
        let confirm = one_button(&app, if busy { "Creating…" } else { "Create" })?;
        *cancels.borrow_mut() = 0;
        cancel.invoke_accessible_default_action();
        settle();
        let calls = *cancels.borrow();
        let (enabled, want) = (cancel.accessible_enabled(), Some(!busy));
        if enabled != want || confirm.accessible_enabled() != want || calls != usize::from(!busy) {
            return Err(format!(
                "busy {busy}: Cancel enabled {enabled:?}, Create enabled {:?} (want {want:?}), \
                 cancel calls {calls}",
                confirm.accessible_enabled()
            ));
        }
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (busy: Cancel and Create disabled, Cancel calls nothing; idle: Cancel calls once)".into())
}

/// R42: Escape closes the open sheet, and ⌘K does nothing while one is open (the keys stay in
/// the sheet; the search behind it gets none).
fn sheets_close_on_escape() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let main = app.global::<MainState>();
    let edits = Rc::new(RefCell::new(Vec::<String>::new()));
    main.on_search_edited({
        let edits = Rc::clone(&edits);
        move |query| edits.borrow_mut().push(query.into())
    });
    let cancels = Rc::new(RefCell::new(0));
    main.on_cancel_create_vault({
        let cancels = Rc::clone(&cancels);
        move || *cancels.borrow_mut() += 1
    });

    // The name dialog: its field has the keyboard.
    bridge::render_main(
        &app,
        &MainVm {
            create_vault: Some(CreateVaultForm::default()),
            ..two_vaults_vm()
        },
    );
    settle();
    command(&app, "k");
    type_text(&app, "x");
    press(&app, Key::Escape);
    if !edits.borrow().is_empty() || *cancels.borrow() != 1 {
        return Err(format!(
            "name dialog: search edits {:?}, cancels {} (want none and 1)",
            edits.borrow(),
            cancels.borrow()
        ));
    }

    // "About sync", opened by "?" of the status line; its "Done" button shows it is open.
    bridge::render_main(&app, &two_vaults_vm());
    settle();
    let open = || ElementHandle::find_by_accessible_label(&app, "Done").count() == 1;
    let help: Vec<_> = ElementHandle::find_by_accessible_label(&app, "About sync")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .collect();
    let [help] = help.as_slice() else {
        return Err(format!("{} \"About sync\" buttons", help.len()));
    };
    if open() {
        return Err("the About sync sheet shows before \"?\"".into());
    }
    help.invoke_accessible_default_action();
    settle();
    if !open() {
        return Err("\"?\" did not open the About sync sheet".into());
    }
    command(&app, "k");
    type_text(&app, "y");
    press(&app, Key::Escape);
    if open() || !edits.borrow().is_empty() {
        return Err(format!(
            "about sheet: open after Escape {}, search edits {:?}",
            open(),
            edits.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (name dialog and About sync: ⌘K reaches no search, Escape closes)".into())
}

/// ⌘K focuses the search field (§8): typed text reaches it only after ⌘K, and each edit goes to
/// the `search-edited` callback (the controller searches on it).
fn command_k_focuses_search() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &two_vaults_vm());
    settle();
    let edits = Rc::new(RefCell::new(Vec::<String>::new()));
    app.global::<MainState>().on_search_edited({
        let edits = Rc::clone(&edits);
        move |query| edits.borrow_mut().push(query.into())
    });
    type_text(&app, "x");
    if !edits.borrow().is_empty() {
        return Err(format!(
            "before ⌘K the typing reached the search: {:?}",
            edits.borrow()
        ));
    }
    command(&app, "k");
    type_text(&app, "bank");
    if *edits.borrow() != ["b", "ba", "ban", "bank"] {
        return Err(format!("after ⌘K the search got {:?}", edits.borrow()));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (no edit before ⌘K; after it each key edits the search)".into())
}

/// For n in 1..=max: a fresh window from `make`, then `start`, n Tabs and one Space; what
/// `observe` saw after the Space. Entry n−1 is the n-th Tab stop after the start.
fn tab_stops(
    make: &dyn Fn() -> (AppWindow, Calls),
    start: &dyn Fn(&AppWindow),
    observe: &dyn Fn(&AppWindow, &Calls) -> Vec<String>,
    max: usize,
) -> Vec<Vec<String>> {
    (1..=max)
        .map(|n| {
            let (app, calls) = make();
            start(&app);
            for _ in 0..n {
                press(&app, Key::Tab);
            }
            key(&app, " ");
            settle();
            let seen = observe(&app, &calls);
            let _ = app.hide();
            seen
        })
        .collect()
}

/// C1: "New item" sits in the toolbar after the search and before Lock: from the search, the
/// first Tab stop opens the new-item menu, the second runs `lock`. Without "New item" (no vault
/// selected) the first stop is Lock.
fn toolbar_keeps_the_tab_order() -> Result<String, String> {
    let observe = |app: &AppWindow, calls: &Calls| -> Vec<String> {
        let mut seen = calls.take();
        if one_button(app, "New Login").is_ok() {
            seen.push("menu".into());
        }
        seen
    };
    let make_with = |can_create: bool| {
        move || {
            let app = shown_window(Page::Main);
            let calls = Calls::new();
            app.on_lock(calls.mark("lock"));
            let vm = MainVm {
                can_create,
                ..two_vaults_vm()
            };
            bridge::render_main(&app, &vm);
            settle();
            (app, calls)
        }
    };
    let start = |app: &AppWindow| command(app, "k");
    let stops = tab_stops(&make_with(true), &start, &observe, 2);
    if stops != [vec!["menu".to_owned()], vec!["lock".to_owned()]] {
        return Err(format!("with New item the stops are {stops:?}"));
    }
    let (app, _) = make_with(false)();
    let shown = ElementHandle::find_by_accessible_label(&app, "New item").count();
    if shown != 0 {
        return Err(format!(
            "{shown} elements are labelled New item without a vault"
        ));
    }
    let stops = tab_stops(&make_with(false), &start, &observe, 1);
    if stops != [vec!["lock".to_owned()]] {
        return Err(format!("without New item the stops are {stops:?}"));
    }
    // R11 (final review F3): a click on Lock does not give it the keyboard (the `PrimaryButton`
    // that it replaces took no focus on a click): a Space after the click does not lock again.
    let (app, calls) = make_with(true)();
    click(&app, &one_button(&app, "Lock")?);
    let clicked = calls.take();
    if clicked != ["lock".to_owned()] {
        return Err(format!("a click on Lock gave {clicked:?}"));
    }
    key(&app, " ");
    settle();
    let after = calls.take();
    if !after.is_empty() {
        return Err(format!("a Space after a click on Lock gave {after:?}"));
    }
    Ok(" (search, New item, Lock; New item absent without a vault; a click on Lock keeps no focus)".into())
}

/// §5 exception 2: while a vault that is not paused shows the relay switch, the switch (in the
/// sync strip) comes before "?" (in the list header); while paused, "?" comes first, as in the
/// banner today. "?" exists once either way.
fn relay_switch_comes_before_about_sync() -> Result<String, String> {
    let observe = |app: &AppWindow, calls: &Calls| -> Vec<String> {
        let mut seen = calls.take();
        if one_button(app, "Done").is_ok() {
            seen.push("about".into());
        }
        seen
    };
    let make_with = |vm: fn() -> MainVm| {
        move || {
            let app = shown_window(Page::Main);
            let calls = Calls::new();
            app.global::<MainState>()
                .on_set_allow_relay(calls.log_bool("relay"));
            bridge::render_main(&app, &vm());
            settle();
            (app, calls)
        }
    };
    let start = |app: &AppWindow| command(app, "k");
    let order = |vm: fn() -> MainVm| -> Result<(usize, usize), String> {
        let (app, _) = make_with(vm)();
        let helps = ElementHandle::find_by_accessible_label(&app, "About sync").count();
        let _ = app.hide();
        if helps != 1 {
            return Err(format!("{helps} elements are labelled About sync"));
        }
        let stops = tab_stops(&make_with(vm), &start, &observe, 60);
        let at = |what: &str| {
            stops
                .iter()
                .position(|seen| seen.iter().any(|s| s.starts_with(what)))
                .ok_or_else(|| format!("no Tab stop gives {what:?}: {stops:?}"))
        };
        Ok((at("relay")?, at("about")?))
    };
    let (relay, about) = order(relay_on_vm)?;
    if relay + 1 != about {
        return Err(format!(
            "not paused: the switch is stop {} and \"?\" stop {} (want the switch just before)",
            relay + 1,
            about + 1
        ));
    }
    let (relay, about) = order(paused_vm)?;
    if about + 1 != relay {
        return Err(format!(
            "paused: \"?\" is stop {} and the switch stop {} (want \"?\" just before)",
            about + 1,
            relay + 1
        ));
    }
    Ok(" (in sync over a relay: switch, then \"?\"; paused: \"?\", then the switch)".into())
}

/// The bridge renders the controller's query back into `MainState.query` inside the field's own
/// `edited` call (`Link::call` renders after the controller method). That set must not move the
/// cursor or lose a key: typing in the middle of the text still lands there.
fn search_edit_survives_render() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &two_vaults_vm());
    settle();
    let main = app.global::<MainState>();
    let edits = Rc::new(RefCell::new(Vec::<String>::new()));
    main.on_search_edited({
        let edits = Rc::clone(&edits);
        let app = app.as_weak();
        move |query| {
            edits.borrow_mut().push(query.to_string());
            // What `render` does after `set_query`: the same text, set from Rust.
            if let Some(app) = app.upgrade() {
                app.global::<MainState>().set_query(query);
            }
        }
    });
    command(&app, "k");
    type_text(&app, "bnk");
    press(&app, Key::LeftArrow);
    press(&app, Key::LeftArrow);
    type_text(&app, "a");
    let query = main.get_query();
    if query != "bank" || edits.borrow().last().map(String::as_str) != Some("bank") {
        return Err(format!(
            "typing after the cursor moved gave {query:?} (edits {:?})",
            edits.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (each edit set back from Rust; a key typed mid-text lands at the cursor)".into())
}

// ------------------------------------------------------------------------ Task 6: detail, edit

/// A concealed value as the detail draws it.
const MASK: &str = "••••••";
/// The password that "Show" reveals in `detail-login-revealed`.
const REVEALED: &str = "correct-horse-battery-staple";
/// The value of the generator panel in `edit-login-generator`.
const GENERATED: &str = "q7#Vb2!xLm9@Rt4$Kp1&";

fn field(name: &str, label: &str, value: &str) -> FieldRow {
    FieldRow {
        field: name.into(),
        label: label.into(),
        value: value.into(),
        concealed: false,
        copyable: true,
        multiline: false,
        file: false,
        note: None,
    }
}

fn concealed(name: &str, label: &str) -> FieldRow {
    FieldRow {
        concealed: true,
        ..field(name, label, MASK)
    }
}

fn multiline(name: &str, label: &str, value: &str) -> FieldRow {
    FieldRow {
        multiline: true,
        ..field(name, label, value)
    }
}

/// "GitHub" of `two_vaults_vm`: a Login in "Dev" with a one-time code.
fn login_detail() -> DetailVm {
    DetailVm {
        title: "GitHub".into(),
        kind: Kind::Login,
        rows: vec![
            field("username", "Username", "your-handle"),
            concealed("password", "Password"),
            field("totp_code", "One-time code", ""),
            FieldRow {
                copyable: false,
                ..concealed("totp", "One-time code secret")
            },
            field("url:0", "Website", "https://github.com/login"),
            multiline(
                "notes",
                "Notes",
                "Recovery codes are in the fire safe, envelope 3. Rotate the token every quarter.",
            ),
        ],
        folder_name: Some("Dev".into()),
        lost_version: None,
        totp: Some(TotpVm {
            code: "287082".into(),
            seconds_left: 21,
            valid: true,
        }),
        error: None,
        can_edit: true,
        confirm_on_use: None,
        can_move: false,
        moving: false,
    }
}

/// `login_detail` with the "Previous password" row under the password (browser extension
/// Task 11).
fn previous_password_detail() -> DetailVm {
    let mut detail = login_detail();
    let at = detail
        .rows
        .iter()
        .position(|r| r.field == "password")
        .expect("the password row");
    detail.rows.insert(
        at + 1,
        FieldRow {
            note: Some("Changed 12 Nov 10:40".into()),
            ..concealed("previous_password", "Previous password")
        },
    );
    detail
}

/// `login_detail` with "Move to vault…" shown (R72): all three header buttons.
fn login_detail_movable() -> DetailVm {
    DetailVm {
        can_move: true,
        ..login_detail()
    }
}

/// "Debit card" of `two_vaults_vm`, in "Finance".
fn card_detail() -> DetailVm {
    DetailVm {
        title: "Debit card".into(),
        kind: Kind::Card,
        rows: vec![
            field("holder", "Cardholder", "Ada Lovelace"),
            concealed("number", "Number"),
            field("expiry", "Expiry", "12/30"),
            concealed("cvv", "Security code"),
            multiline("notes", "Notes", "Daily limit 2,000 DKK."),
        ],
        folder_name: Some("Finance".into()),
        lost_version: None,
        totp: None,
        error: None,
        can_edit: true,
        confirm_on_use: None,
        can_move: false,
        moving: false,
    }
}

/// `two_vaults_vm` with item `n` selected and `detail` in the pane; "New item" shows.
fn with_detail(n: u8, detail: DetailVm) -> MainVm {
    MainVm {
        selected_entry: Some(entry_id(n)),
        detail: Some(detail),
        can_create: true,
        auto_lock_line: "Auto-lock after 15 min".into(),
        ..two_vaults_vm()
    }
}

/// An Identity added to `two_vaults_vm` and shown.
fn identity_vm() -> MainVm {
    let mut vm = with_detail(
        6,
        DetailVm {
            title: "Me".into(),
            kind: Kind::Identity,
            rows: vec![
                field("name", "Name", "Ada King Lovelace"),
                field("company", "Company", "Analytical Engines Ltd"),
                multiline(
                    "address",
                    "Address",
                    "12 St James's Square\nFlat 3\nSW1Y 4JH London\nUnited Kingdom",
                ),
                field("phone", "Phone", "+44 20 7946 0000"),
                field("email", "Email", "ada@example.com"),
            ],
            folder_name: None,
            lost_version: None,
            totp: None,
            error: None,
            can_edit: true,
            confirm_on_use: None,
            can_move: false,
            moving: false,
        },
    );
    vm.rows
        .push(entry(vault_id(1), 6, Kind::Identity, "Me", "Identity"));
    vm
}

/// "GitHub" with a lost parallel edit: the notice in the detail, the mark in the list.
fn lost_version_vm() -> MainVm {
    let mut vm = with_detail(
        4,
        DetailVm {
            lost_version: Some(
                "Another version of this item was saved on another device at the same time. It \
                 is stored but not shown."
                    .into(),
            ),
            ..login_detail()
        },
    );
    for row in &mut vm.rows {
        row.lost_version = row.id == entry_id(4);
    }
    vm
}

/// The bytes of the file field of the Secret cases (R65): an ASCII marker, repeated to 20 KiB.
const MARKER: &str = "QXZJ-MARKER-7781";
/// A sops age identity.
const AGE_KEY: &str = "AGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQS";

fn marker_bytes() -> Vec<u8> {
    MARKER.bytes().cycle().take(20_480).collect()
}

/// "Deploy secrets" of `two_vaults_vm` (item 3): a concealed age key, an AWS key id, a keystore
/// file, notes, and the confirm flag on.
fn secret_detail() -> DetailVm {
    DetailVm {
        title: "Deploy secrets".into(),
        kind: Kind::Secret,
        rows: vec![
            FieldRow {
                multiline: true,
                ..concealed("field:SOPS_AGE_KEY", "SOPS_AGE_KEY")
            },
            multiline(
                "field:AWS_ACCESS_KEY_ID",
                "AWS_ACCESS_KEY_ID",
                "AKIAIOSFODNN7EXAMPLE",
            ),
            FieldRow {
                copyable: false,
                file: true,
                ..field("field:keystore.p12", "keystore.p12", "20,480 bytes")
            },
            multiline("notes", "Notes", "Rotate the AWS key every 90 days."),
        ],
        folder_name: None,
        lost_version: None,
        totp: None,
        error: None,
        can_edit: true,
        confirm_on_use: Some("Ask before a connected app uses this item".into()),
        can_move: false,
        moving: false,
    }
}

/// The edit form of "Deploy secrets", measured at `size`, with `errors`.
fn secret_edit_form(size: usize, errors: Vec<String>) -> EditForm {
    let text = |name: &str, value: &str, concealed: bool| SecretFieldForm {
        name: name.into(),
        value: FieldValueForm::Text(Zeroizing::new(value.into())),
        concealed,
    };
    EditForm::new(
        vault_id(1),
        Some(entry_id(3)),
        None,
        KindForm::Secret(SecretForm {
            title: "Deploy secrets".into(),
            fields: vec![
                text("SOPS_AGE_KEY", AGE_KEY, true),
                text("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE", false),
                SecretFieldForm {
                    name: "keystore.p12".into(),
                    value: FieldValueForm::Bytes {
                        len: 20_480,
                        data: Zeroizing::new(marker_bytes()),
                    },
                    concealed: false,
                },
            ],
            notes: "Rotate the AWS key every 90 days.".into(),
            confirm_on_use: true,
            size,
            errors,
            ..SecretForm::default()
        }),
    )
}

/// `form` in the edit pane, through the bridge's own mapping (`render_edit`, `render_secret`,
/// and the Folder picker of Task 8: "No folder").
fn show_secret_form(app: &AppWindow, form: &EditForm) {
    bridge::render_edit(app, Some(form), None, None);
    bridge::render_secret(app, Some(form), 1, false);
    bridge::render_folder_picker(app, &personal_folders(), 0);
}

/// A stored Secret: a concealed text (`SECRET`) and a file of `marker_bytes()`.
fn marker_secret() -> Entry {
    Entry::new(EntryBody::Secret(Secret {
        title: "Keys".into(),
        fields: vec![
            SecretField {
                name: "SOPS_AGE_KEY".into(),
                value: SecretValue::Text(SECRET.into()),
                concealed: true,
            },
            SecretField {
                name: "keystore.p12".into(),
                value: SecretValue::Bytes(marker_bytes()),
                concealed: false,
            },
        ],
        notes: String::new(),
        confirm_on_use: false,
    }))
}

/// Every string of the detail and of the edit form that holds a part of the marker (any 6
/// characters in a row of it, also across its repeat), and every element that exposes one: its
/// accessible value, label, description or placeholder (R65).
fn marker_hits(app: &AppWindow) -> Vec<String> {
    let twice = format!("{MARKER}{MARKER}");
    let parts: Vec<&str> = (0..MARKER.len()).map(|i| &twice[i..i + 6]).collect();
    let holds = |text: &str| parts.iter().any(|p| text.contains(p));
    let detail = app.global::<DetailState>();
    let edit = app.global::<EditState>();
    let secret = app.global::<SecretEditState>();
    let mut strings: Vec<(String, String)> = Vec::new();
    for (i, row) in detail.get_rows().iter().enumerate() {
        for (what, text) in [
            ("field", row.field),
            ("label", row.label),
            ("value", row.value),
        ] {
            strings.push((format!("detail row {i} {what}"), text.into()));
        }
    }
    for (i, row) in secret.get_fields().iter().enumerate() {
        for (what, text) in [("name", row.name), ("text", row.text), ("size", row.size)] {
            strings.push((format!("form row {i} {what}"), text.into()));
        }
    }
    for (what, text) in [
        ("detail title", detail.get_title()),
        ("detail subtitle", detail.get_subtitle()),
        ("revealed value", detail.get_revealed_value()),
        ("confirm line", detail.get_confirm_line()),
        ("form title", edit.get_title()),
        ("form notes", edit.get_notes()),
        ("form heading", edit.get_heading()),
        ("form error", edit.get_error()),
        ("secret meter", secret.get_size()),
        ("secret messages", secret.get_errors()),
    ] {
        strings.push((what.into(), text.into()));
    }
    let mut hits: Vec<String> = strings
        .into_iter()
        .filter(|(_, text)| holds(text))
        .map(|(what, _)| what)
        .collect();
    for element in app.root_element().query_descendants().find_all() {
        let exposed = [
            element.accessible_value(),
            element.accessible_label(),
            element.accessible_description(),
            element.accessible_placeholder_text(),
        ];
        if exposed.into_iter().flatten().any(|t| holds(&t)) {
            hits.push(format!("element {:?}", element.type_name()));
        }
    }
    hits
}

/// R65 (ADR 0023: "never the content"): a stored Secret with a file field whose bytes are an
/// ASCII marker. Its detail and its edit form (filled by the controller's own path) show the
/// size "20,480 bytes"; no string of `DetailState`, `EditState` or `SecretEditState`, no model
/// row and no element of the window holds any part of the marker.
fn bytes_never_reach_the_window() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, core) = real_controller(dir.path())?;
    let vault = core.vault().create("Work").map_err(|e| e.to_string())?;
    let item = marker_secret();
    let id = item.entry_id;
    core.entry().save(vault, &item).map_err(|e| e.to_string())?;
    c.ui.selected_vault = Some(vault);
    c.ui.rows = vec![summary_of(vault, &item)];
    c.ui.selected_entry = Some(id);
    c.ui.detail = Some(EntryDetail::of(vault, &item));
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let sizes: Vec<String> = app
        .global::<DetailState>()
        .get_rows()
        .iter()
        .filter(|r| r.file)
        .map(|r| r.value.into())
        .collect();
    if sizes != ["20,480 bytes"] {
        return Err(format!("the detail's file rows show {sizes:?}"));
    }
    let mut hits = marker_hits(&app);

    let generation = c.ui.action_generation;
    let read = core.entry().get(vault, id).map_err(|e| e.to_string())?;
    let _ = c.apply_edit(generation, vault, id, Ok(read));
    bridge::render(&app, &c);
    settle();
    let rows: Vec<(bool, String)> = app
        .global::<SecretEditState>()
        .get_fields()
        .iter()
        .map(|r| (r.bytes, r.size.into()))
        .collect();
    if rows != [(false, String::new()), (true, "20,480 bytes".to_owned())] {
        return Err(format!("the form's rows show {rows:?}"));
    }
    hits.extend(marker_hits(&app).into_iter().map(|h| format!("form: {h}")));
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !hits.is_empty() {
        return Err(format!(
            "a part of the file's bytes is in: {}",
            hits.join(", ")
        ));
    }
    Ok(" (detail and form: the size only, no part of the bytes in any string or element)".into())
}

/// Each control of the Secret form and of its detail calls its callback with the right
/// argument: the title, notes, name and value edits, Add, Up, Down, Remove, the two toggles,
/// "Load from file…", and "Save to file" (field and label: the panel's file name).
fn secret_actions_reach_their_callbacks() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(3, secret_detail()));
    settle();
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let detail = app.global::<DetailState>();
    detail.on_save_file({
        let calls = Rc::clone(&calls);
        move |field, label| calls.borrow_mut().push(format!("save {field} {label}"))
    });
    one_button(&app, "Save keystore.p12 to file")?.invoke_accessible_default_action();

    show_secret_form(&app, &secret_edit_form(1_234, Vec::new()));
    settle();
    let secret = app.global::<SecretEditState>();
    let log2 = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |i: i32, text: SharedString| calls.borrow_mut().push(format!("{prefix} {i} {text}"))
    };
    let log1 = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |text: SharedString| calls.borrow_mut().push(format!("{prefix} {text}"))
    };
    let index = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |i: i32| calls.borrow_mut().push(format!("{prefix} {i}"))
    };
    secret.on_title_edited(log1("title"));
    secret.on_notes_edited(log1("notes"));
    secret.on_rename_field(log2("name"));
    secret.on_set_text(log2("text"));
    secret.on_remove_field(index("remove"));
    secret.on_toggle_concealed(index("conceal"));
    secret.on_load_file(index("load"));
    secret.on_move_field({
        let calls = Rc::clone(&calls);
        move |from, to| calls.borrow_mut().push(format!("move {from} {to}"))
    });
    secret.on_add_field({
        let calls = Rc::clone(&calls);
        move |bytes| calls.borrow_mut().push(format!("add {bytes}"))
    });
    secret.on_toggle_confirm({
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push("confirm".into())
    });
    // ⌘A, then one key: one edit each.
    for (label, text) in [
        ("Title", "T"),
        ("Field 2 name", "N"),
        ("Field 2 value", "V"),
    ] {
        click(&app, &one_field(&app, label)?);
        command(&app, "a");
        type_text(&app, text);
    }
    for label in [
        "Move field 2 up",
        "Move field 2 down",
        "Remove field 3",
        "Load a file into field 3",
    ] {
        one_button(&app, label)?.invoke_accessible_default_action();
    }
    // The taller form puts the two Add buttons below the window (the accessibility tree has
    // only what the window shows): scroll to them, then back.
    scroll_form_down(&app);
    for label in ["Add text field", "Add file field…"] {
        one_button(&app, label)?.invoke_accessible_default_action();
    }
    app.window().dispatch_event(WindowEvent::PointerScrolled {
        position: LogicalPosition::new(750.0, 300.0),
        delta_x: 0.0,
        delta_y: 2000.0,
    });
    settle();
    switch(&app, "Concealed (field 2)")?.invoke_accessible_default_action();
    // The first field and the last cannot move further.
    let up = one_button(&app, "Move field 1 up")?;
    let down = one_button(&app, "Move field 3 down")?;
    if up.accessible_enabled() != Some(false) || down.accessible_enabled() != Some(false) {
        return Err("the first field can move up, or the last down".into());
    }
    // The notes and the confirm toggle are under the fold of the form: the search sees only
    // what the `Flickable` shows.
    scroll_form_down(&app);
    click(&app, &one_field(&app, "Notes")?);
    command(&app, "a");
    type_text(&app, "Z");
    switch(&app, "Ask before a connected app uses this item")?.invoke_accessible_default_action();
    app.hide().map_err(|e| e.to_string())?;
    let expected = [
        "save field:keystore.p12 keystore.p12",
        "title T",
        "name 1 N",
        "text 1 V",
        "move 1 0",
        "move 1 2",
        "remove 2",
        "load 2",
        "add false",
        "add true",
        "conceal 1",
        "notes Z",
        "confirm",
    ];
    if *calls.borrow() != expected {
        return Err(format!("calls {:?}, expected {expected:?}", calls.borrow()));
    }
    Ok(" (Save to file, four edits, Up, Down, Remove, Load, Add ×2, both toggles)".into())
}

/// The wheel over the edit form, down to its end.
fn scroll_form_down(app: &AppWindow) {
    app.window().dispatch_event(WindowEvent::PointerScrolled {
        position: LogicalPosition::new(750.0, 300.0),
        delta_x: 0.0,
        delta_y: -2000.0,
    });
    settle();
}

/// R78: a multiline `PasswordField` (a Secret's concealed text here; Task 6's private key too),
/// shown, scrolls vertically and keeps its cursor in view: 60 lines typed, the cursor at the end,
/// so the input has moved up in its box and its last line is in the box; the wheel scrolls it
/// back to its first line. ⌘C does nothing (R26). Concealed again, no part of the value is in the
/// accessibility tree (R8).
fn shown_multiline_value_scrolls_to_its_cursor() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(3, secret_detail()));
    show_secret_form(&app, &secret_edit_form(1_234, Vec::new()));
    settle();
    let field = one_field(&app, "Field 1 value")?;
    reveal(&app, &field)?;
    click(&app, &field);
    command(&app, "a");
    let value: Vec<String> = (1..=60)
        .map(|i| format!("line {i:02} of the value"))
        .collect();
    type_text(&app, &value.join("\n"));
    let field = one_field(&app, "Field 1 value")?;
    let inputs = field
        .query_descendants()
        .match_type_name("TextInput")
        .find_all();
    let [input] = inputs.as_slice() else {
        return Err(format!("{} inputs in the field", inputs.len()));
    };
    let (top, height) = (field.absolute_position().y, field.size().height);
    let (input_top, input_height) = (input.absolute_position().y, input.size().height);
    if input_top >= top {
        return Err(format!(
            "the shown value did not scroll: the input starts at {input_top}, the field at {top}"
        ));
    }
    let input_bottom = input_top + input_height;
    if input_bottom > top + height + 1.0 {
        return Err(format!(
            "the last line is under the field: the input ends at {input_bottom}, the field at {}",
            top + height
        ));
    }
    let at = LogicalPosition::new(
        field.absolute_position().x + field.size().width / 2.0,
        top + height / 2.0,
    );
    app.window().dispatch_event(WindowEvent::PointerScrolled {
        position: at,
        delta_x: 0.0,
        delta_y: 5000.0,
    });
    settle();
    let back = input.absolute_position().y - field.absolute_position().y;
    if !(0.0..=8.0).contains(&back) {
        return Err(format!(
            "the wheel did not scroll back to the first line: the input starts {back} px under \
             the field's top"
        ));
    }
    *clipboard_slot() = None;
    command(&app, "a");
    command(&app, "c");
    if clipboard_slot().is_some() {
        return Err("⌘C copied the shown value".into());
    }
    let hide: Vec<_> = field
        .query_descendants()
        .match_predicate(|e| e.accessible_label().as_deref() == Some("Hide password"))
        .find_all();
    let [hide] = hide.as_slice() else {
        return Err(format!("{} \"Hide password\" buttons", hide.len()));
    };
    hide.invoke_accessible_default_action();
    settle();
    let exposed = exposing(&app, &["of the value"]);
    app.hide().map_err(|e| e.to_string())?;
    if exposed > 0 {
        return Err(format!("{exposed} elements expose the concealed value"));
    }
    Ok(format!(
        " (60 lines shown: the input moved up by {:.0} px, its end in the box; the wheel back to \
         the top; ⌘C nothing; concealed: not exposed)",
        top - input_top
    ))
}

/// The one switch labelled `label` that the window shows now.
fn switch(app: &AppWindow, label: &str) -> Result<ElementHandle, String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, label)
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Switch))
        .collect();
    match found.as_slice() {
        [switch] => Ok(switch.clone()),
        _ => Err(format!("{} switches are labelled {label:?}", found.len())),
    }
}

/// The edit form of "GitHub" with the generator open.
fn login_form_with_generator() -> EditForm {
    let mut form = EditForm::new(
        vault_id(1),
        Some(entry_id(4)),
        Some(entry_id(10)),
        KindForm::Login(LoginForm {
            title: "GitHub".into(),
            username: "your-handle".into(),
            password: Zeroizing::new(REVEALED.into()),
            urls: "https://github.com/login".into(),
            totp_secret: Zeroizing::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            notes: "Recovery codes are in the fire safe.".into(),
        }),
    );
    form.generator = Some(GeneratorState {
        options: GeneratorOptions::default(),
        value: Some(Zeroizing::new(GENERATED.into())),
        error: None,
    });
    form
}

type Ctl = AppController<MemTransport>;

/// A controller on an unlocked core of its own (in `dir`), on the main window. Its runtime posts
/// nothing (no load runs here).
fn real_controller(dir: &Path) -> Result<(Ctl, Rt, Core), String> {
    real_controller_with(dir, Arc::new(NoPost))
}

/// `real_controller` whose runtime posts its completions to `post`.
fn real_controller_with(dir: &Path, post: Arc<dyn UiPost>) -> Result<(Ctl, Rt, Core), String> {
    real_controller_on(dir, post, MemoryKeyStore::default())
}

/// `real_controller_with` on the key store `keystore` (Task 12: its Touch ID double).
fn real_controller_on(
    dir: &Path,
    post: Arc<dyn UiPost>,
    keystore: MemoryKeyStore,
) -> Result<(Ctl, Rt, Core), String> {
    let core = Core::open(CoreConfig {
        db_path: dir.join("p2pass.sqlite3"),
        keystore: KeyStore::Memory(keystore),
        kdf: KdfParams::TEST,
        clock: Clock::System,
        device_name: "Mac A".into(),
    })
    .map_err(|e| e.to_string())?;
    core.setup("correct horse").map_err(|e| e.to_string())?;
    let rt = Rt::start(post);
    let net = MemNetwork::new();
    let node = {
        let _rt = rt.tokio().enter();
        Node::start(core.clone(), net.transport(core.peer_id()))
    };
    let online: OnlineCheck = Arc::new(
        |_: Duration| -> Pin<Box<dyn Future<Output = bool> + Send>> { Box::pin(async { true }) },
    );
    let mut c = AppController::new(node, online);
    // R60 (m8): no harness controller touches the system pasteboard.
    c.set_clipboard(CopyClipboard::Memory(MemoryClipboard::default()));
    if c.ui.page != CtlPage::Main {
        return Err("an unlocked core does not start on the main window".into());
    }
    Ok((c, rt, core))
}

/// The one-time code secret of `bank_login`.
const TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// A Login with a password and a one-time code secret.
fn bank_login() -> Entry {
    Entry::new(EntryBody::Login(Login {
        title: "Bank".into(),
        username: "me@example.com".into(),
        password: SECRET.into(),
        urls: vec!["https://bank.example".into()],
        totp_secret: Some(TOTP.into()),
        notes: "Branch 12".into(),
    }))
}

/// The summary of `entry` as the list holds it.
fn summary_of(vault: VaultId, entry: &Entry) -> EntrySummary {
    EntrySummary {
        vault,
        id: entry.entry_id,
        kind: entry.kind(),
        title: entry.body.title().into(),
        username: None,
        urls: Vec::new(),
        rp_id: None,
        folder: None,
        field_names: Vec::new(),
        lost_version: false,
    }
}

/// Every string of `DetailState` and `EditState` that is not empty, and every model with rows.
fn entry_data_left(app: &AppWindow) -> Vec<String> {
    let detail = app.global::<DetailState>();
    let edit = app.global::<EditState>();
    let secret = app.global::<SecretEditState>();
    let mut left: Vec<String> = [
        ("detail title", detail.get_title()),
        ("detail subtitle", detail.get_subtitle()),
        ("detail letter", detail.get_letter()),
        ("lost-version notice", detail.get_lost_version()),
        ("detail error", detail.get_error()),
        ("revealed field", detail.get_revealed_field()),
        ("revealed value", detail.get_revealed_value()),
        ("one-time code", detail.get_totp_code()),
        ("code seconds", detail.get_totp_left()),
        ("form heading", edit.get_heading()),
        ("form title error", edit.get_title_error()),
        ("form error", edit.get_error()),
        ("fork warning", edit.get_fork_warning()),
        ("passkey site", edit.get_rp_id()),
        ("title", edit.get_title()),
        ("notes", edit.get_notes()),
        ("username", edit.get_username()),
        ("password", edit.get_password()),
        ("urls", edit.get_urls()),
        ("one-time code secret", edit.get_totp_secret()),
        ("private key", edit.get_private_key()),
        ("public key", edit.get_public_key()),
        ("comment", edit.get_comment()),
        ("holder", edit.get_holder()),
        ("number", edit.get_number()),
        ("expiry", edit.get_expiry()),
        ("cvv", edit.get_cvv()),
        ("first name", edit.get_first_name()),
        ("middle name", edit.get_middle_name()),
        ("last name", edit.get_last_name()),
        ("company", edit.get_company()),
        ("address line 1", edit.get_address_line1()),
        ("address line 2", edit.get_address_line2()),
        ("city", edit.get_city()),
        ("region", edit.get_region()),
        ("postal code", edit.get_postal_code()),
        ("country", edit.get_country()),
        ("phone", edit.get_phone()),
        ("email", edit.get_email()),
        ("passkey name", edit.get_rp_name()),
        ("user name", edit.get_user_name()),
        ("generated value", edit.get_generated()),
        ("generator message", edit.get_generator_error()),
        ("confirm line", detail.get_confirm_line()),
        ("secret meter", secret.get_size()),
        ("secret messages", secret.get_errors()),
        ("secret confirm label", secret.get_confirm_label()),
    ]
    .into_iter()
    .filter(|(_, text)| !text.is_empty())
    .map(|(what, text)| format!("{what} {text:?}"))
    .collect();
    let rows = detail.get_rows().row_count();
    if rows > 0 {
        left.push(format!("{rows} detail rows"));
    }
    let fields = secret.get_fields().row_count();
    if fields > 0 {
        left.push(format!("{fields} Secret field rows"));
    }
    // Task 8: the Folder picker names the folders of the vault.
    let folders = edit.get_folders().row_count();
    if folders > 0 {
        left.push(format!("{folders} Folder picker choices"));
    }
    for (what, on) in [
        ("a shown detail", detail.get_shown()),
        ("a running code timer", detail.get_totp_running()),
        ("an open form", edit.get_open()),
        ("an open generator", edit.get_generator_open()),
        ("a checked confirm-on-use", edit.get_confirm_on_use()),
        ("a checked Secret confirm", secret.get_confirm_on_use()),
    ] {
        if on {
            left.push(what.into());
        }
    }
    left
}

/// R50 (R36 extended, spec §7): the detail pane (with a revealed value and the one-time code)
/// and an edit form (with typed text) live in the `DetailState` and `EditState` globals, which
/// outlive the page. A real controller fills them through `bridge::render`; after a lock the same
/// `render` leaves every one of their strings blank and every model empty, and no element of the
/// window exposes what was typed or revealed.
fn detail_and_edit_clear_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, core) = real_controller(dir.path())?;
    let vault = core.vault().create("Work").map_err(|e| e.to_string())?;
    let bank = bank_login();
    core.entry().save(vault, &bank).map_err(|e| e.to_string())?;
    c.ui.vaults = vec![VaultView {
        summary: VaultSummary {
            id: vault,
            name: "Work".into(),
            entry_count: 1,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: Vec::new(),
        no_folder: 1,
        others: false,
    }];
    c.ui.selected_vault = Some(vault);
    c.ui.rows = vec![EntrySummary {
        lost_version: true,
        ..summary_of(vault, &bank)
    }];
    c.ui.selected_entry = Some(bank.entry_id);
    c.ui.detail = Some(EntryDetail::of(vault, &bank));
    c.ui.revealed = Some((
        bank.entry_id,
        "password".into(),
        Zeroizing::new(SECRET.into()),
    ));

    // The detail, revealed.
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let detail = app.global::<DetailState>();
    let shown = [
        ("title", detail.get_title()),
        ("revealed value", detail.get_revealed_value()),
        ("one-time code", detail.get_totp_code()),
        ("lost-version notice", detail.get_lost_version()),
    ];
    if let Some((what, _)) = shown.iter().find(|(_, text)| text.is_empty()) {
        return Err(format!("the populated detail has no {what}"));
    }
    if detail.get_revealed_value() != SECRET || detail.get_rows().row_count() == 0 {
        return Err("the detail does not show the revealed password".into());
    }

    // The edit form, with typed text.
    c.ui.edit = Some(EditForm::new(
        vault,
        Some(bank.entry_id),
        None,
        KindForm::Login(LoginForm {
            title: "Bank".into(),
            password: Zeroizing::new(SECRET.into()),
            ..LoginForm::default()
        }),
    ));
    bridge::render(&app, &c);
    settle();
    click(&app, &one_field(&app, "Title")?);
    command(&app, "a");
    type_text(&app, "Bank typed");
    let edit = app.global::<EditState>();
    if edit.get_title() != "Bank typed" || edit.get_password() != SECRET {
        return Err(format!(
            "the open form holds title {:?}: the typing did not reach it",
            edit.get_title()
        ));
    }

    c.lock();
    bridge::render(&app, &c);
    settle();
    let mut left = entry_data_left(&app);
    let exposed = app
        .root_element()
        .query_descendants()
        .find_all()
        .into_iter()
        .filter(|e| {
            [e.accessible_value(), e.accessible_label()]
                .into_iter()
                .flatten()
                .any(|t| t.contains(SECRET) || t.contains("typed") || t.contains("Bank"))
        })
        .count();
    if exposed > 0 {
        left.push(format!("{exposed} elements that expose the item"));
    }
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !left.is_empty() {
        return Err(format!(
            "after the lock the window still holds: {}",
            left.join(", ")
        ));
    }
    let secret = secret_form_clears_on_lock()?;
    Ok(format!(
        " (revealed detail and typed form, then a lock: every string blank, no model rows;{secret})"
    ))
}

/// The Secret part of `detail_and_edit_clear_on_lock` (R50, Task 7): a Secret with a concealed
/// text (revealed in the detail) and a file field; its edit form filled by the controller's own
/// path (`apply_edit`), typed into (a name and the concealed value); then a lock and `render`.
/// No string, model row or element of the window keeps the value, the typing or the file's
/// bytes.
fn secret_form_clears_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, core) = real_controller(dir.path())?;
    let vault = core.vault().create("Work").map_err(|e| e.to_string())?;
    let item = marker_secret();
    let id = item.entry_id;
    core.entry().save(vault, &item).map_err(|e| e.to_string())?;
    c.ui.selected_vault = Some(vault);
    c.ui.rows = vec![summary_of(vault, &item)];
    c.ui.selected_entry = Some(id);
    c.ui.detail = Some(EntryDetail::of(vault, &item));
    c.ui.revealed = Some((
        id,
        "field:SOPS_AGE_KEY".into(),
        Zeroizing::new(SECRET.into()),
    ));
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    if app.global::<DetailState>().get_revealed_value() != SECRET {
        return Err("the Secret detail does not show the revealed value".into());
    }

    let generation = c.ui.action_generation;
    let read = core.entry().get(vault, id).map_err(|e| e.to_string())?;
    let _ = c.apply_edit(generation, vault, id, Ok(read));
    bridge::render(&app, &c);
    settle();
    let secret = app.global::<SecretEditState>();
    if secret.get_fields().row_count() != 2 {
        return Err(format!(
            "the Secret form shows {} field rows",
            secret.get_fields().row_count()
        ));
    }
    click(&app, &one_field(&app, "Field 1 name")?);
    command(&app, "a");
    type_text(&app, "AGE typed");
    click(&app, &one_field(&app, "Field 1 value")?);
    command(&app, "a");
    type_text(&app, "typed value");

    c.lock();
    bridge::render(&app, &c);
    settle();
    let mut left = entry_data_left(&app);
    let exposed = exposing(&app, &[SECRET, "typed", "AGE"]);
    if exposed > 0 {
        left.push(format!("{exposed} elements that expose the Secret"));
    }
    left.extend(marker_hits(&app));
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !left.is_empty() {
        return Err(format!(
            "after the lock the window still holds the Secret: {}",
            left.join(", ")
        ));
    }
    Ok(" a Secret form with a concealed text and a file, typed, then a lock: all empty".into())
}

/// The elements of `app` whose accessible value or label holds one of `texts`.
fn exposing(app: &AppWindow, texts: &[&str]) -> usize {
    app.root_element()
        .query_descendants()
        .find_all()
        .into_iter()
        .filter(|e| {
            [e.accessible_value(), e.accessible_label()]
                .into_iter()
                .flatten()
                .any(|t| texts.iter().any(|x| t.contains(x)))
        })
        .count()
}

/// R51 (R43): a row select changes `selected-entry` and the detail, not the entries model (the
/// same `ModelRc`, so the 10,000-row list is not rebuilt); an entry change updates the rows of
/// that one model in place. The note gives the time of one `bridge::render` with 10,000 rows
/// (this build).
fn select_keeps_entries_model() -> Result<String, String> {
    const ROWS: usize = 10_000;
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, _core) = real_controller(dir.path())?;
    let vault = vault_id(1);
    c.ui.vaults = vec![VaultView {
        summary: VaultSummary {
            id: vault,
            name: "Big".into(),
            entry_count: ROWS,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: Vec::new(),
        no_folder: ROWS,
        others: false,
    }];
    c.ui.selected_vault = Some(vault);
    c.ui.rows = (0..ROWS)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            EntrySummary {
                vault,
                id: EntryId(id),
                kind: Kind::Login,
                title: format!("Item {i:05}"),
                username: Some(format!("user{i}@example.com")),
                urls: Vec::new(),
                rp_id: None,
                folder: None,
                field_names: Vec::new(),
                lost_version: false,
            }
        })
        .collect();
    let app = shown_window(Page::Main);
    let main = app.global::<MainState>();
    let render = |c: &Ctl| {
        let started = std::time::Instant::now();
        bridge::render(&app, c);
        started.elapsed()
    };
    let first = render(&c);
    let model = main.get_entries();
    if model.row_count() != ROWS {
        return Err(format!("{} rows rendered", model.row_count()));
    }

    // Selects: the shortest of 5, each to another row. A select, a reveal, a hide and a tick of
    // the one-time code write nothing into the entries model (R60a); only `selected-entry` and
    // the detail change.
    let writes = bridge::entries_model_writes;
    let mut select = Duration::MAX;
    for i in 0..5 {
        let mut pick = bank_login();
        pick.entry_id = c.ui.rows[1_000 * (i + 1)].id;
        c.ui.selected_entry = Some(pick.entry_id);
        c.ui.detail = Some(EntryDetail::of(vault, &pick));
        let before = writes();
        select = select.min(render(&c));
        let key = format!("{}:{}", vault.to_hex(), pick.entry_id.to_hex());
        if main.get_selected_entry() != key.as_str() {
            return Err(format!("selected-entry is {:?}", main.get_selected_entry()));
        }
        if main.get_entries() != model {
            return Err("a select rebuilt the entries model".into());
        }
        if !app.global::<DetailState>().get_shown() {
            return Err("a select showed no detail".into());
        }
        c.ui.revealed = Some((
            pick.entry_id,
            "password".into(),
            Zeroizing::new(SECRET.into()),
        ));
        render(&c);
        bridge::render_totp(&app, c.totp_vm(1_700_000_000).as_ref());
        c.ui.revealed = None;
        render(&c);
        let written = writes() - before;
        if written != 0 {
            return Err(format!(
                "a select, a reveal, a code tick and a hide wrote {written} times into the \
                 entries model"
            ));
        }
    }

    // An entry change (`EntriesChanged`, then the list read): the rows change in place. Each
    // time is the shortest of 3 renders.
    let title = |i: usize| main.get_entries().row_data(i).map(|r| r.title.to_string());
    let mut one_changed = Duration::MAX;
    for n in 0..3 {
        c.ui.rows[4_000].title = format!("Item renamed {n}");
        let before = writes();
        one_changed = one_changed.min(render(&c));
        if writes() - before != 1 {
            return Err(format!("one changed row: {} writes", writes() - before));
        }
        if title(4_000) != Some(format!("Item renamed {n}"))
            || title(4_001).as_deref() != Some("Item 04001")
        {
            return Err(format!("after one change row 4000 is {:?}", title(4_000)));
        }
    }
    let mut one_removed = Duration::MAX;
    for _ in 0..3 {
        let gone = c.ui.rows.remove(7_000);
        one_removed = one_removed.min(render(&c));
        let shown = main.get_entries().row_count();
        if shown != ROWS - 1 || title(7_000).as_deref() != Some("Item 07001") {
            return Err(format!(
                "after one delete {shown} rows, row 7000 is {:?}",
                title(7_000)
            ));
        }
        c.ui.rows.insert(7_000, gone);
        render(&c);
    }
    // Another list (every row differs): its content at once.
    let mut new_list = Duration::MAX;
    for n in 0..3 {
        for row in &mut c.ui.rows {
            row.title = format!("{} (list {n})", &row.title[..10]);
        }
        new_list = new_list.min(render(&c));
        if title(9_999) != Some(format!("Item 09999 (list {n})"))
            || main.get_entries().row_count() != ROWS
        {
            return Err(format!(
                "after a new list the last row is {:?}",
                title(9_999)
            ));
        }
    }
    if main.get_entries() != model {
        return Err("the entries model of the window changed".into());
    }
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    Ok(format!(
        " ({ROWS} rows, one render, the shortest of 3 to 5: first {first:.1?}, select \
         {select:.1?}, one row changed {one_changed:.1?}, one row deleted {one_removed:.1?}, \
         every row changed {new_list:.1?}; one model, updated in place)"
    ))
}

/// "Use" of the generator panel puts its value into the form's password field (Slint-side: the
/// typing of the other fields stays) and asks the controller to close the panel.
fn generator_use_fills_password() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(4, login_detail()));
    bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
    settle();
    // The card is taller than the window now: "Use" is at the end of the scrolled form.
    scroll_form_down(&app);
    let edit = app.global::<EditState>();
    let closes = Rc::new(RefCell::new(0));
    edit.on_close_generator({
        let closes = Rc::clone(&closes);
        move || *closes.borrow_mut() += 1
    });
    if edit.get_password() != REVEALED {
        return Err(format!("the form's password is {:?}", edit.get_password()));
    }
    let buttons: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Use")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .collect();
    let [use_button] = buttons.as_slice() else {
        return Err(format!("{} \"Use\" buttons", buttons.len()));
    };
    use_button.invoke_accessible_default_action();
    settle();
    if edit.get_password() != GENERATED || *closes.borrow() != 1 {
        return Err(format!(
            "after Use the password is {:?} and the panel was asked to close {} times",
            edit.get_password(),
            closes.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (the value is in the password field; the panel closes)".into())
}

/// Spec §5 exception 3: the generator card's Tab order is Close, Regenerate, Length, the four
/// character sets, "Use" (Regenerate moved above Length with the value box). From the Title field:
/// Space on Close closes (the password stays), on Regenerate asks for a new value with the options
/// unchanged, on Length does nothing, on a set toggles that set, on "Use" fills the password.
fn generator_keeps_the_tab_order() -> Result<String, String> {
    let make = || {
        let app = shown_window(Page::Main);
        let calls = Calls::new();
        bridge::render_main(&app, &with_detail(4, login_detail()));
        bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
        let edit = app.global::<EditState>();
        edit.on_close_generator(calls.mark("close"));
        let log = Rc::clone(&calls.0);
        edit.on_generate(move |o| {
            let on = |b: bool| if b { "on" } else { "off" };
            log.borrow_mut().push(format!(
                "changed len={} a-z={} A-Z={} 0-9={} sym={}",
                o.length,
                on(o.lower),
                on(o.upper),
                on(o.digits),
                on(o.symbols)
            ));
        });
        settle();
        (app, calls)
    };
    let observe = |app: &AppWindow, calls: &Calls| -> Vec<String> {
        let mut seen = calls.take();
        if app.global::<EditState>().get_password() == GENERATED {
            seen.push("use".into());
        }
        seen
    };
    let start = |app: &AppWindow| {
        if let Ok(title) = one_field(app, "Title") {
            click(app, &title);
        }
    };
    let stops = tab_stops(&make, &start, &observe, 60);
    let first = |what: &str| {
        stops
            .iter()
            .position(|seen| seen.iter().any(|s| s == what))
            .ok_or_else(|| format!("no Tab stop gives {what:?}: {stops:?}"))
    };
    let close = first("close")?;
    let regenerate = first("changed len=20 a-z=on A-Z=on 0-9=on sym=on")?;
    let lower = first("changed len=20 a-z=off A-Z=on 0-9=on sym=on")?;
    let upper = first("changed len=20 a-z=on A-Z=off 0-9=on sym=on")?;
    let digits = first("changed len=20 a-z=on A-Z=on 0-9=off sym=on")?;
    let symbols = first("changed len=20 a-z=on A-Z=on 0-9=on sym=off")?;
    let use_stop = first("use")?;
    if regenerate != close + 1 {
        return Err(format!(
            "Regenerate is stop {} and Close stop {}: {stops:?}",
            regenerate + 1,
            close + 1
        ));
    }
    // Length: one stop between Regenerate and the first set, and Space does nothing there.
    if lower != regenerate + 2 || !stops[regenerate + 1].is_empty() {
        return Err(format!(
            "Length is not the one silent stop between Regenerate and a–z: {stops:?}"
        ));
    }
    if [upper, digits, symbols] != [lower + 1, lower + 2, lower + 3] || use_stop != symbols + 1 {
        return Err(format!("the sets and Use are not in order: {stops:?}"));
    }
    Ok(" (Close, Regenerate, Length, a–z, A–Z, 0–9, !#$%, Use)".into())
}

/// §7.5: the generator's slider maps the pointer as the Cupertino one of Slint 1.18.1
/// (`common/slider-base.slint`): a press off the thumb sets `mouse-x * (max - min) / width + min`
/// (the whole width, not the rail), a drag adds `dx * (max - min) / (width - thumb)` to the value
/// at the press. Length is 4..128, 20 now (thumb 16 px wide). The controller gets the rounded value.
fn generator_slider_maps_pointer_like_cupertino() -> Result<String, String> {
    let (min, max) = (4.0_f32, 128.0_f32);
    let make = || {
        let app = shown_window(Page::Main);
        bridge::render_main(&app, &with_detail(4, login_detail()));
        bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
        let lengths = Rc::new(RefCell::new(Vec::<i32>::new()));
        app.global::<EditState>().on_generate({
            let lengths = Rc::clone(&lengths);
            move |o| lengths.borrow_mut().push(o.length)
        });
        settle();
        (app, lengths)
    };
    let slider = |app: &AppWindow| -> Result<ElementHandle, String> {
        let found: Vec<_> = ElementHandle::find_by_accessible_label(app, "Length")
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Slider))
            .collect();
        match found.as_slice() {
            [s] => Ok(s.clone()),
            _ => Err(format!("{} sliders are labelled Length", found.len())),
        }
    };
    let button = PointerEventButton::Left;
    let mut seen = Vec::new();
    for fraction in [0.25_f32, 0.5, 0.9] {
        let (app, lengths) = make();
        let s = slider(&app)?;
        let (at, size) = (s.absolute_position(), s.size());
        let mx = size.width * fraction;
        let position = LogicalPosition::new(at.x + mx, at.y + size.height / 2.0);
        let window = app.window();
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
        settle();
        let want = (mx * (max - min) / size.width + min).round() as i32;
        let got = lengths.borrow().clone();
        if got != [want] {
            return Err(format!(
                "a click at {fraction} of the width gave {got:?}, want [{want}]"
            ));
        }
        seen.push(want);
        let _ = app.hide();
    }
    // A drag from the thumb (value 20): dx * range / (width - 16) on top of 20.
    let (app, lengths) = make();
    let s = slider(&app)?;
    let (at, size) = (s.absolute_position(), s.size());
    let thumb_x = (size.width - 16.0) * (20.0 - min) / (max - min) + 8.0;
    let dx = size.width * 0.4;
    let y = at.y + size.height / 2.0;
    let window = app.window();
    let from = LogicalPosition::new(at.x + thumb_x, y);
    let to = LogicalPosition::new(at.x + thumb_x + dx, y);
    window.dispatch_event(WindowEvent::PointerMoved { position: from });
    window.dispatch_event(WindowEvent::PointerPressed {
        position: from,
        button,
    });
    for step in 1..=4 {
        let position = LogicalPosition::new(at.x + thumb_x + dx * step as f32 / 4.0, y);
        window.dispatch_event(WindowEvent::PointerMoved { position });
        settle();
    }
    window.dispatch_event(WindowEvent::PointerReleased {
        position: to,
        button,
    });
    settle();
    let want = (20.0 + dx * (max - min) / (size.width - 16.0)).round() as i32;
    let got = lengths.borrow().last().copied();
    if got != Some(want) {
        return Err(format!("a drag of {dx} px gave {got:?}, want {want}"));
    }
    let _ = app.hide();
    Ok(format!(
        " (clicks at 25, 50, 90 % gave {seen:?}; a drag gave {want})"
    ))
}

/// C12: at the minimum window (860x520) the generator card keeps its Characters / Words segments
/// and "Close" inside the card, and the card inside the window with the 20 px form margin, in both
/// modes.
fn narrow_generator_keeps_its_row_in_the_card() -> Result<String, String> {
    let (width, height) = (860.0_f32, 520.0_f32);
    let mut report = Vec::new();
    for passphrase in [false, true] {
        let app = sized_window(Page::Main, width, height);
        bridge::render_main(&app, &with_detail(4, login_detail()));
        let mut form = login_form_with_generator();
        if let Some(g) = form.generator.as_mut() {
            g.options.passphrase = passphrase;
        }
        bridge::render_edit(&app, Some(&form), None, None);
        settle();
        // The card starts below the window's fold: the wheel brings its first row into view.
        app.window().dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(600.0, 300.0),
            delta_x: 0.0,
            delta_y: -230.0,
        });
        settle();
        let mode = if passphrase { "Words" } else { "Characters" };
        let card = ElementHandle::find_by_accessible_label(&app, "Password generator")
            .find(|e| e.accessible_role() == Some(AccessibleRole::Groupbox))
            .ok_or("no generator card")?;
        let (c, cs) = (card.absolute_position(), card.size());
        if c.x + cs.width > width - 20.0 {
            return Err(format!(
                "{mode}: the card ends at {} of {width}",
                c.x + cs.width
            ));
        }
        for label in ["Characters", "Words", "Close"] {
            let b = one_button(&app, label)?;
            let (at, size) = (b.absolute_position(), b.size());
            if at.x < c.x || at.x + size.width > c.x + cs.width - 18.0 + 0.5 {
                return Err(format!(
                    "{mode}: {label:?} spans {}..{} in a card {}..{}",
                    at.x,
                    at.x + size.width,
                    c.x,
                    c.x + cs.width
                ));
            }
        }
        report.push(format!("{mode}: card {:.0}..{:.0}", c.x, c.x + cs.width));
        let _ = app.hide();
    }
    Ok(format!(" ({})", report.join("; ")))
}

/// Final review F8 (R18): the generator's "Characters" heading duplicates the segment's name, so
/// it is not in the accessibility tree: of the elements labelled "Characters" only the segment
/// has a role, and the heading is on screen (it has the role none).
fn generator_heading_is_not_announced() -> Result<String, String> {
    let app = sized_window(Page::Main, 1100.0, 700.0);
    bridge::render_main(&app, &with_detail(4, login_detail()));
    bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
    settle();
    app.window().dispatch_event(WindowEvent::PointerScrolled {
        position: LogicalPosition::new(600.0, 300.0),
        delta_x: 0.0,
        delta_y: -230.0,
    });
    settle();
    let roles: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Characters")
        .map(|e| e.accessible_role())
        .collect();
    let silent = roles
        .iter()
        .filter(|r| **r == Some(AccessibleRole::None))
        .count();
    if roles.len() != 2 || silent != 1 {
        return Err(format!(
            "the elements labelled \"Characters\" have the roles {roles:?}, expected the segment and the silent heading"
        ));
    }
    Ok(" (the segment and the silent heading)".into())
}

/// The edit form of a new Card (`identity`: false) or Identity, in the main window of `vm`.
fn show_card_or_identity_form(app: &AppWindow, vm: &MainVm, identity: bool) {
    show_main(app, vm);
    let kind = if identity {
        KindForm::Identity(Default::default())
    } else {
        KindForm::Card(Default::default())
    };
    bridge::render_edit(
        app,
        Some(&EditForm::new(vault_id(1), None, None, kind)),
        None,
        None,
    );
    settle();
}

/// Final review F1: at the minimum window (860x520) the form is about 266 px wide. The Card's
/// Expiry and Security code and the Identity's three names (minimums 120 + 12 + 160 and
/// 3 x 120 + 2 x 12 px) have their right edge inside the pane and do not overlap; the row
/// stacks. At 1100x700 they sit side by side in one row.
fn narrow_card_and_identity_forms_keep_their_inputs_in_the_pane() -> Result<String, String> {
    let mut report = Vec::new();
    for (identity, labels) in [
        (false, vec!["Expiry", "Security code"]),
        (true, vec!["First name", "Middle name", "Last name"]),
    ] {
        let kind = if identity { "Identity" } else { "Card" };
        for (width, height, stacked) in [(860.0_f32, 520.0_f32, true), (1100.0, 700.0, false)] {
            let app = sized_window(Page::Main, width, height);
            let vm = if identity {
                identity_vm()
            } else {
                with_detail(2, card_detail())
            };
            show_card_or_identity_form(&app, &vm, identity);
            let pane_right = f64::from(width) - 20.0;
            // The search sees only what the form shows: scroll until every input is in view.
            let mut boxes = Vec::new();
            for _ in 0..40 {
                boxes = Vec::new();
                for label in &labels {
                    let found: Vec<_> = ElementHandle::find_by_accessible_label(&app, label)
                        .filter(|e| e.accessible_role() == Some(AccessibleRole::TextInput))
                        .collect();
                    if let [e] = found.as_slice() {
                        let (at, size) = (e.absolute_position(), e.size());
                        boxes.push((*label, at.x, at.y, at.x + size.width, at.y + size.height));
                    }
                }
                if boxes.len() == labels.len() {
                    break;
                }
                app.window().dispatch_event(WindowEvent::PointerScrolled {
                    position: LogicalPosition::new(750.0, 300.0),
                    delta_x: 0.0,
                    delta_y: -60.0,
                });
                settle();
            }
            if boxes.len() != labels.len() {
                return Err(format!("{kind} at {width}: only {boxes:?} came into view"));
            }
            for (i, a) in boxes.iter().enumerate() {
                if f64::from(a.3) > pane_right {
                    return Err(format!(
                        "{kind} at {width}: {:?} ends at {} > {pane_right}",
                        a.0, a.3
                    ));
                }
                for b in &boxes[i + 1..] {
                    if a.1 < b.3 && b.1 < a.3 && a.2 < b.4 && b.2 < a.4 {
                        return Err(format!(
                            "{kind} at {width}: {:?} and {:?} overlap",
                            a.0, b.0
                        ));
                    }
                }
            }
            // The inputs differ in height (the text field's element is its inner input), so a
            // row is: the vertical ranges of every pair overlap.
            let one_row = boxes
                .iter()
                .all(|a| boxes.iter().all(|b| a.2 < b.4 && b.2 < a.4));
            if one_row == stacked {
                return Err(format!(
                    "{kind} at {width}: expected {}, got {boxes:?}",
                    if stacked { "a stack" } else { "one row" }
                ));
            }
            report.push(format!(
                "{kind} {width}: {}",
                if stacked { "stacked" } else { "one row" }
            ));
            let _ = app.hide();
        }
    }
    Ok(format!(" ({})", report.join("; ")))
}

/// The bridge writes a form's fields once (its number): a render of the same form, as after any
/// core event, keeps what the user typed; a new form (a new number) replaces it.
fn edit_form_keeps_typing_across_renders() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(4, login_detail()));
    let form = login_form_with_generator();
    bridge::render_edit(&app, Some(&form), None, None);
    settle();
    click(&app, &one_field(&app, "Username")?);
    command(&app, "a");
    type_text(&app, "your-handle-2");
    bridge::render_edit(&app, Some(&form), None, None);
    settle();
    let edit = app.global::<EditState>();
    if edit.get_username() != "your-handle-2" {
        return Err(format!(
            "a render of the same form set the username to {:?}",
            edit.get_username()
        ));
    }
    let mut next = login_form_with_generator();
    next.generation += 1;
    bridge::render_edit(&app, Some(&next), None, None);
    settle();
    if edit.get_username() != "your-handle" {
        return Err(format!(
            "a new form kept the typed username {:?}",
            edit.get_username()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (a render of the same form keeps the typing; a new form replaces it)".into())
}

/// R11: the icon buttons of the edit forms keep the keyboard behaviour of the controls they
/// replace. Login form, from the Title field: the Tab stops reach the Password field and then
/// "Generate…" (Space opens the generator), and never the password eye; a click on "Generate…"
/// takes no focus (a Space after it opens nothing a second time). Secret form: Up, Down and
/// Remove are never a stop, while the field's name input is.
fn edit_form_keeps_the_tab_order_of_its_icon_buttons() -> Result<String, String> {
    let make_login = || {
        let app = shown_window(Page::Main);
        let calls = Calls::new();
        bridge::render_main(&app, &with_detail(4, login_detail()));
        let mut form = login_form_with_generator();
        form.generator = None;
        bridge::render_edit(&app, Some(&form), None, None);
        app.global::<EditState>()
            .on_open_generator(calls.mark("generate"));
        settle();
        (app, calls)
    };
    let observe = |app: &AppWindow, calls: &Calls| -> Vec<String> {
        let mut seen = calls.take();
        // The field that has the keyboard takes this letter.
        type_text(app, "~");
        let edit = app.global::<EditState>();
        for (name, text) in [
            ("username", edit.get_username()),
            ("password", edit.get_password()),
        ] {
            if text.contains('~') {
                seen.push(name.into());
            }
        }
        if ElementHandle::find_by_accessible_label(app, "Hide password").count() > 0 {
            seen.push("eye".into());
        }
        seen
    };
    let start = |app: &AppWindow| {
        if let Ok(title) = one_field(app, "Title") {
            click(app, &title);
        }
    };
    let stops = tab_stops(&make_login, &start, &observe, 10);
    let at = |what: &str| stops.iter().position(|seen| seen.iter().any(|s| s == what));
    let (Some(password), Some(generate)) = (at("password"), at("generate")) else {
        return Err(format!(
            "no stop reaches the Password field and Generate…: {stops:?}"
        ));
    };
    if generate != password + 1 {
        return Err(format!(
            "Generate… is stop {} and the Password field stop {}: {stops:?}",
            generate + 1,
            password + 1
        ));
    }
    if at("eye").is_some() {
        return Err(format!("a Tab stop is the password eye: {stops:?}"));
    }

    let (app, calls) = make_login();
    start(&app);
    click(&app, &one_button(&app, "Generate…")?);
    key(&app, " ");
    settle();
    let seen = observe(&app, &calls);
    let _ = app.hide();
    if seen != ["generate"] {
        return Err(format!(
            "a click on Generate… and a Space gave {seen:?}, want one call (no focus on click)"
        ));
    }

    let make_secret = || {
        let app = shown_window(Page::Main);
        let calls = Calls::new();
        bridge::render_main(&app, &with_detail(3, secret_detail()));
        show_secret_form(&app, &secret_edit_form(1_234, Vec::new()));
        let secret = app.global::<SecretEditState>();
        secret.on_move_field({
            let calls = Rc::clone(&calls.0);
            move |from, to| calls.borrow_mut().push(format!("move {from} {to}"))
        });
        secret.on_remove_field({
            let calls = Rc::clone(&calls.0);
            move |i| calls.borrow_mut().push(format!("remove {i}"))
        });
        secret.on_rename_field({
            let calls = Rc::clone(&calls.0);
            move |i, _| calls.borrow_mut().push(format!("name {i}"))
        });
        settle();
        (app, calls)
    };
    let observe = |_: &AppWindow, calls: &Calls| calls.take();
    let seen: Vec<String> = tab_stops(&make_secret, &start, &observe, 24)
        .into_iter()
        .flatten()
        .collect();
    if let Some(bad) = seen
        .iter()
        .find(|c| c.starts_with("move") || c.starts_with("remove"))
    {
        return Err(format!("Tab reached {bad:?}: {seen:?}"));
    }
    if !seen.iter().any(|c| c.starts_with("name")) {
        return Err(format!("Tab never reached a field name: {seen:?}"));
    }
    Ok(format!(
        " (Title, Folder, Username, Password, Generate…; no eye; Up, Down and Remove: no stop; Secret stops gave {seen:?})"
    ))
}

/// C12: at the minimum window (860x520) the edit pane is about 306 px wide, 266 px inside its
/// padding. Every control of a Secret field row (name, switch, Up, Down, Remove, Load) and both
/// Add buttons have their right edge inside the pane and do not overlap another control of
/// their row. The form is scrolled to its top and then to its end: the accessibility tree has
/// only what the window shows.
fn narrow_secret_form_keeps_its_controls_in_the_pane() -> Result<String, String> {
    let (width, height) = (860.0_f32, 520.0_f32);
    let app = sized_window(Page::Main, width, height);
    bridge::render_main(&app, &with_detail(3, secret_detail()));
    show_secret_form(&app, &secret_edit_form(1_234, Vec::new()));
    settle();
    let pane_right = width as f64 - 20.0;
    let mut seen = 0;
    type Edges = (String, f32, f32, f32, f32);
    let mut rows: Vec<Vec<Edges>> = Vec::new();
    for scrolled in [false, true] {
        if scrolled {
            scroll_form_down(&app);
        }
        for n in 1..=3 {
            let mut row = Vec::new();
            for (label, role) in [
                (format!("Field {n} name"), AccessibleRole::TextInput),
                (format!("Concealed (field {n})"), AccessibleRole::Switch),
                (format!("Move field {n} up"), AccessibleRole::Button),
                (format!("Move field {n} down"), AccessibleRole::Button),
                (format!("Remove field {n}"), AccessibleRole::Button),
                (
                    format!("Load a file into field {n}"),
                    AccessibleRole::Button,
                ),
            ] {
                let found: Vec<_> = ElementHandle::find_by_accessible_label(&app, &label)
                    .filter(|e| e.accessible_role() == Some(role))
                    .collect();
                if let [e] = found.as_slice() {
                    let (at, size) = (e.absolute_position(), e.size());
                    row.push((label, at.x, at.y, at.x + size.width, at.y + size.height));
                }
            }
            rows.push(row);
        }
        let mut adds = Vec::new();
        for label in ["Add text field", "Add file field…"] {
            if let Ok(b) = one_button(&app, label) {
                let (at, size) = (b.absolute_position(), b.size());
                adds.push((
                    label.to_owned(),
                    at.x,
                    at.y,
                    at.x + size.width,
                    at.y + size.height,
                ));
            }
        }
        if scrolled && adds.len() != 2 {
            return Err(format!("{} Add buttons found after the scroll", adds.len()));
        }
        rows.push(adds);
    }
    for row in &rows {
        for (i, a) in row.iter().enumerate() {
            seen += 1;
            if f64::from(a.3) > pane_right {
                return Err(format!("{:?} ends at {} > {pane_right}", a.0, a.3));
            }
            for b in &row[i + 1..] {
                if a.1 < b.3 && b.1 < a.3 && a.2 < b.4 && b.2 < a.4 {
                    return Err(format!("{:?} and {:?} overlap", a.0, b.0));
                }
            }
        }
    }
    if seen < 12 {
        return Err(format!("only {seen} controls were found"));
    }
    Ok(format!(
        " ({seen} controls inside the pane at {width}x{height}, none overlapping)"
    ))
}

/// The one button labelled `label`.
fn one_button(app: &AppWindow, label: &str) -> Result<ElementHandle, String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, label)
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Button))
        .collect();
    match found.as_slice() {
        [button] => Ok(button.clone()),
        _ => Err(format!("{} buttons are labelled {label:?}", found.len())),
    }
}

/// C12: at the minimum window (860x520) the detail pane is about 306 px wide. "Edit", "Move to
/// vault…" and "Delete" lie inside the window, do not overlap, and sit below the detail title.
fn narrow_detail_keeps_its_buttons_in_the_pane() -> Result<String, String> {
    let (width, height) = (860.0, 520.0);
    let app = sized_window(Page::Main, width, height);
    bridge::render_main(&app, &with_detail(4, login_detail_movable()));
    settle();
    // The list row carries the title too: the header title is the one furthest to the right.
    let title = ElementHandle::find_by_accessible_label(&app, "GitHub")
        .max_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x))
        .ok_or("no element is labelled \"GitHub\"")?;
    let title_bottom = title.absolute_position().y + title.size().height;
    let mut boxes = Vec::new();
    for label in ["Edit", "Move to vault…", "Delete"] {
        let button = one_button(&app, label)?;
        let (at, size) = (button.absolute_position(), button.size());
        if at.x < 0.0 || at.y < 0.0 || at.x + size.width > width || at.y + size.height > height {
            return Err(format!("{label:?} is outside the window: {at:?}, {size:?}"));
        }
        if at.y < title_bottom {
            return Err(format!(
                "{label:?} (top {}) is not below the title (bottom {title_bottom})",
                at.y
            ));
        }
        boxes.push((label, at.x, at.y, at.x + size.width, at.y + size.height));
    }
    for (i, a) in boxes.iter().enumerate() {
        for b in &boxes[i + 1..] {
            if a.1 < b.3 && b.1 < a.3 && a.2 < b.4 && b.2 < a.4 {
                return Err(format!("{:?} and {:?} overlap", a.0, b.0));
            }
        }
    }
    // R10: at the default window the pane is about 547 px; with three buttons the title would
    // get about 120 px, so the buttons go under it and the title keeps its room. A wide window
    // puts them beside the title again (the two layouts share one instance of the buttons).
    for (w, h, beside) in [(1100.0, 700.0, false), (1600.0, 800.0, true)] {
        app.window().set_size(slint::LogicalSize::new(w, h));
        settle();
        let title = ElementHandle::find_by_accessible_label(&app, "GitHub")
            .max_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x))
            .ok_or("no element is labelled \"GitHub\"")?;
        if title.size().width < 200.0 {
            return Err(format!(
                "at {w}x{h} the title is {} px wide",
                title.size().width
            ));
        }
        let edit = one_button(&app, "Edit")?;
        let below = edit.absolute_position().y >= title.absolute_position().y + title.size().height;
        if below == beside {
            return Err(format!(
                "at {w}x{h} Edit is {} the title, expected {}",
                if below { "below" } else { "beside" },
                if beside { "beside" } else { "below" }
            ));
        }
    }
    Ok(
        "the three header buttons lie inside the window, apart, below the title; at 1100 the \
        title keeps 200 px or more and the buttons are under it, at 1600 beside it"
            .into(),
    )
}

/// A login whose notes and revealed password are long (many words, so they wrap in any pane).
fn long_values_vm() -> MainVm {
    let notes = "Recovery codes are in the fire safe, envelope 3. Rotate the token every quarter. \
                 The spare key is with the neighbour; ask before you use it, and write the date \
                 on the envelope when you do.";
    with_detail(
        4,
        DetailVm {
            rows: vec![
                field("username", "Username", "your-handle"),
                concealed("password", "Password"),
                multiline("notes", "Notes", notes),
            ],
            ..login_detail_movable()
        },
    )
}

/// I2: a wrapped value (a revealed password, long notes) keeps inside its card, and its right
/// edge inside the window, when the window gets wider, narrower and wider again.
fn detail_values_follow_the_window_width() -> Result<String, String> {
    let app = sized_window(Page::Main, 1100.0, 700.0);
    bridge::render_main(&app, &long_values_vm());
    let revealed = "a very long revealed password that is made of many separate words so that it \
                    has to wrap into several lines in a narrow detail pane";
    bridge::render_revealed(&app, Some(("password", revealed)));
    settle();
    let mut seen = Vec::new();
    for (w, h) in [
        (1100.0, 700.0),
        (860.0, 520.0),
        (1100.0, 700.0),
        (1600.0, 800.0),
        (860.0, 520.0),
    ] {
        app.window().set_size(slint::LogicalSize::new(w, h));
        settle();
        let cards: Vec<_> = ElementHandle::find_by_element_id(&app, "DetailCard::card")
            .filter(|c| c.size().height > 4.0)
            .collect();
        if cards.len() != 2 {
            return Err(format!(
                "at {w}x{h} {} cards are drawn, expected 2",
                cards.len()
            ));
        }
        let mut lines = 0;
        for text in [revealed, "Recovery codes are in the fire safe"] {
            let found: Vec<_> = ElementHandle::find_by_accessible_label(&app, text).collect();
            let found: Vec<_> = if found.is_empty() {
                // The notes text starts with `text`: find it by the label prefix.
                ElementHandle::find_by_element_type_name(&app, "Text")
                    .filter(|e| e.accessible_label().is_some_and(|l| l.starts_with(text)))
                    .collect()
            } else {
                found
            };
            let [value] = found.as_slice() else {
                return Err(format!("at {w}x{h} {} elements show {text:?}", found.len()));
            };
            let (at, size) = (value.absolute_position(), value.size());
            let card = cards
                .iter()
                .find(|c| {
                    let cp = c.absolute_position();
                    at.y >= cp.y && at.y <= cp.y + c.size().height
                })
                .ok_or_else(|| format!("at {w}x{h} {text:?} is in no card"))?;
            let cp = card.absolute_position();
            if at.y + size.height > cp.y + card.size().height {
                return Err(format!(
                    "at {w}x{h} the value {text:?} ends at {} below its card's end {}",
                    at.y + size.height,
                    cp.y + card.size().height
                ));
            }
            if at.x + size.width > w || at.x + size.width > cp.x + card.size().width {
                return Err(format!(
                    "at {w}x{h} the value {text:?} ends at x {} (card end {}, window {w})",
                    at.x + size.width,
                    cp.x + card.size().width
                ));
            }
            if size.height > 20.0 {
                lines += 1;
            }
        }
        seen.push(format!("{w}x{h}: {lines} wrapped"));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(format!(" ({})", seen.join(", ")))
}

/// I3: the detail's Copy, Show and Hide were text buttons with no focus: they are no Tab stops
/// now either. From the search, Tab through the window and press Space at each stop: Edit,
/// Move to vault… and Delete are reached, "Copy …" and "Show …" never.
fn detail_copy_show_hide_stay_out_of_the_tab_order() -> Result<String, String> {
    let make = || {
        let app = shown_window(Page::Main);
        let calls = Calls::new();
        let detail = app.global::<DetailState>();
        detail.on_edit(calls.mark("edit"));
        detail.on_delete(calls.mark("delete"));
        detail.on_move_to_vault(calls.mark("move"));
        detail.on_hide(calls.mark("hide"));
        detail.on_copy(calls.log("copy"));
        detail.on_reveal(calls.log("reveal"));
        bridge::render_main(&app, &with_detail(4, login_detail_movable()));
        settle();
        (app, calls)
    };
    let observe = |_: &AppWindow, calls: &Calls| calls.take();
    let start = |app: &AppWindow| command(app, "k");
    let seen: Vec<String> = tab_stops(&make, &start, &observe, 30)
        .into_iter()
        .flatten()
        .collect();
    if let Some(bad) = seen
        .iter()
        .find(|c| c.starts_with("copy") || c.starts_with("reveal") || *c == "hide")
    {
        return Err(format!("Tab reached {bad:?}: {seen:?}"));
    }
    for want in ["edit", "move", "delete"] {
        if !seen.iter().any(|c| c == want) {
            return Err(format!("Tab never reached {want}: {seen:?}"));
        }
    }
    Ok(format!(
        " (callbacks that Space ran at the first 30 stops: {seen:?})"
    ))
}

/// I4: the header's buttons are one instance: when the window is resized across the point where
/// they move, the keyboard stays on "Move to vault…" (R86 gave it back there), and Space opens
/// the picker again, in both directions.
fn detail_buttons_keep_the_keyboard_across_the_breakpoint() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (ctl, rt, app) = move_fixture(dir.path())?;
    let open = |app: &AppWindow| one_button(app, "Move to Home").is_ok();
    let result = (|| {
        // 1100: stacked. Open and close the picker: the focus is on the button (R86).
        click(&app, &one_button(&app, "Move to vault…")?);
        press(&app, Key::Escape);
        let mut seen = Vec::new();
        for (w, h) in [
            (1600.0, 800.0),
            (1100.0, 700.0),
            (860.0, 520.0),
            (1600.0, 800.0),
        ] {
            app.window().set_size(slint::LogicalSize::new(w, h));
            settle();
            key(&app, " ");
            settle();
            if !open(&app) {
                return Err(format!(
                    "after the resize to {w}x{h}, Space did not open the picker"
                ));
            }
            press(&app, Key::Escape);
            if open(&app) {
                return Err(format!("at {w}x{h} Escape did not close the picker"));
            }
            seen.push(format!("{w}x{h}"));
        }
        Ok(seen.join(", "))
    })();
    app.hide().map_err(|e| e.to_string())?;
    drop(ctl);
    drop(rt);
    Ok(format!(
        " (Space opens the picker after each resize: {})",
        result?
    ))
}

/// Each new control of Task 6 calls its callback with the right argument: a list row, the
/// row buttons (Show, Hide, Copy), Edit, Delete, Dismiss, and the new-item menu.
fn actions_reach_their_callbacks() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &lost_version_vm());
    settle();
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let log = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |arg: SharedString| calls.borrow_mut().push(format!("{prefix} {arg}"))
    };
    let mark = |what: &'static str| {
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push(what.to_owned())
    };
    let main = app.global::<MainState>();
    main.on_select_entry(log("select"));
    main.on_new_entry({
        let calls = Rc::clone(&calls);
        move |kind| calls.borrow_mut().push(format!("new {kind}"))
    });
    let detail = app.global::<DetailState>();
    detail.on_reveal(log("reveal"));
    detail.on_copy(log("copy"));
    detail.on_hide(mark("hide"));
    detail.on_edit(mark("edit"));
    detail.on_delete(mark("delete"));
    detail.on_dismiss_lost_version(mark("dismiss"));

    let bank: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Bank")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::ListItem))
        .collect();
    let [bank] = bank.as_slice() else {
        return Err(format!("{} list rows labelled \"Bank\"", bank.len()));
    };
    bank.invoke_accessible_default_action();
    for label in [
        "Show Password",
        "Copy Username",
        "Copy One-time code",
        "Copy Website",
        "Edit",
        "Delete",
        "Dismiss",
    ] {
        one_button(&app, label)?.invoke_accessible_default_action();
    }
    bridge::render_revealed(&app, Some(("password", REVEALED)));
    settle();
    one_button(&app, "Hide Password")?.invoke_accessible_default_action();
    one_button(&app, "New item")?.invoke_accessible_default_action();
    settle();
    one_button(&app, "New Login")?.invoke_accessible_default_action();
    app.hide().map_err(|e| e.to_string())?;
    let bank_key = format!("{}:{}", vault_id(1).to_hex(), entry_id(1).to_hex());
    let expected = [
        format!("select {bank_key}"),
        "reveal password".into(),
        "copy username".into(),
        "copy totp_code".into(),
        "copy url:0".into(),
        "edit".into(),
        "delete".into(),
        "dismiss".into(),
        "hide".into(),
        "new 2".into(),
    ];
    if *calls.borrow() != expected {
        return Err(format!("calls {:?}, expected {expected:?}", calls.borrow()));
    }
    Ok(" (a row, Show, Hide, Copy ×3, Edit, Delete, Dismiss, New → Login)".into())
}

/// R50 (R25 extended): a new session while the form stays mounted (an event lag keeps the main
/// page) empties every kind of edit field by itself: a `TextField`, a `PasswordField` and a
/// `TextArea`, typed into and then the `Session` epoch changed, as `render` does after
/// `new_session()`.
fn edit_fields_clear_on_new_session() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(2, card_detail()));
    bridge::render_edit(
        &app,
        Some(&EditForm::new(
            vault_id(1),
            Some(entry_id(2)),
            None,
            KindForm::Card(Default::default()),
        )),
        None,
        None,
    );
    settle();
    for (label, text) in [("Title", "Visa"), ("Number", SECRET), ("Notes", "limit")] {
        click(&app, &one_field(&app, label)?);
        type_text(&app, text);
    }
    let edit = app.global::<EditState>();
    let typed = [edit.get_title(), edit.get_number(), edit.get_notes()];
    if typed != ["Visa", SECRET, "limit"] {
        return Err(format!("the typing gave {typed:?}"));
    }
    let session = app.global::<Session>();
    session.set_epoch(session.get_epoch() + 1);
    settle();
    let left = [edit.get_title(), edit.get_number(), edit.get_notes()];
    app.hide().map_err(|e| e.to_string())?;
    if left.iter().any(|t| !t.is_empty()) {
        return Err(format!("after the new session the fields hold {left:?}"));
    }
    let secret = secret_rows_clear_on_new_session()?;
    Ok(format!(
        " (Title, Number and Notes typed, then a new session: all three empty;{secret})"
    ))
}

/// The Secret part of `edit_fields_clear_on_new_session` (R50, Task 7): the inputs of the field
/// rows (a name `TextField`, a concealed value `PasswordField`, a plain value `TextArea`) are not
/// bound to a global, so each clear shows in its `edited` callback: after the new session, one
/// more key gives that key alone.
fn secret_rows_clear_on_new_session() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(3, secret_detail()));
    show_secret_form(&app, &secret_edit_form(1_234, Vec::new()));
    settle();
    let edits = Rc::new(RefCell::new(Vec::<String>::new()));
    let secret = app.global::<SecretEditState>();
    secret.on_rename_field({
        let edits = Rc::clone(&edits);
        move |i, text| edits.borrow_mut().push(format!("name {i} {text}"))
    });
    secret.on_set_text({
        let edits = Rc::clone(&edits);
        move |i, text| edits.borrow_mut().push(format!("text {i} {text}"))
    });
    let fields = ["Field 1 name", "Field 1 value", "Field 2 value"];
    for label in fields {
        click(&app, &one_field(&app, label)?);
        command(&app, "a");
        type_text(&app, SECRET);
    }
    let typed = edits.borrow().last().cloned();
    if typed.as_deref() != Some(&format!("text 1 {SECRET}")) {
        return Err(format!("the typing gave {:?}", edits.borrow()));
    }
    let before = edits.borrow().len();
    let session = app.global::<Session>();
    session.set_epoch(session.get_epoch() + 1);
    settle();
    // R177: the clear of the new session (and its marker text) sends no edit.
    if edits.borrow().len() != before {
        return Err(format!(
            "the new session sent edits: {:?}",
            &edits.borrow()[before..]
        ));
    }
    edits.borrow_mut().clear();
    for label in fields {
        click(&app, &one_field(&app, label)?);
        type_text(&app, "z");
    }
    let after = edits.borrow().clone();
    app.hide().map_err(|e| e.to_string())?;
    if after != ["name 0 z", "text 0 z", "text 1 z"] {
        return Err(format!("after the new session one key gave {after:?}"));
    }
    Ok(" the name, concealed and plain inputs of the Secret rows too".into())
}

/// §7, R54: while a form shows (here New Card over a Login with a one-time code), the detail pane
/// is not mounted, and `DetailState` holds none of its values: no field, no code. No element of
/// the window exposes the Login's password, its code secret or its code.
fn form_hides_the_detail_secrets() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, core) = real_controller(dir.path())?;
    let vault = core.vault().create("Work").map_err(|e| e.to_string())?;
    let bank = bank_login();
    core.entry().save(vault, &bank).map_err(|e| e.to_string())?;
    c.ui.selected_vault = Some(vault);
    c.ui.rows = vec![summary_of(vault, &bank)];
    c.ui.selected_entry = Some(bank.entry_id);
    c.ui.detail = Some(EntryDetail::of(vault, &bank));
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let detail = app.global::<DetailState>();
    if detail.get_totp_code().is_empty() || detail.get_rows().row_count() == 0 {
        return Err("the Login's detail does not show".into());
    }

    c.new_entry(Kind::Card);
    bridge::render(&app, &c);
    settle();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let codes: Vec<String> = [now.saturating_sub(30), now, now + 30]
        .into_iter()
        .filter_map(|t| code(TOTP, t).ok().map(|(code, _)| code))
        .collect();
    let mut left = Vec::new();
    for (what, text) in [
        ("title", detail.get_title()),
        ("subtitle", detail.get_subtitle()),
        ("code", detail.get_totp_code()),
        ("code seconds", detail.get_totp_left()),
    ] {
        if !text.is_empty() {
            left.push(format!("{what} {text:?}"));
        }
    }
    if detail.get_shown() || detail.get_rows().row_count() > 0 || detail.get_totp_running() {
        left.push("a shown detail with rows or a running code".into());
    }
    let exposed = app
        .root_element()
        .query_descendants()
        .find_all()
        .into_iter()
        .filter(|e| {
            [e.accessible_value(), e.accessible_label()]
                .into_iter()
                .flatten()
                .any(|t| {
                    t.contains(SECRET)
                        || t.contains(TOTP)
                        || codes.iter().any(|code| t.contains(code.as_str()))
                })
        })
        .count();
    if exposed > 0 {
        left.push(format!(
            "{exposed} elements that expose a secret or the code"
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !left.is_empty() {
        return Err(format!(
            "with New Card open the window holds: {}",
            left.join(", ")
        ));
    }
    Ok(" (New Card over a Login with a code: no detail field, no code, no secret exposed)".into())
}

// ------------------------------------------------------------------------ PasswordField

/// The typed text of the `PasswordField` checks.
const SECRET: &str = "hunter2";

/// R8, spec §12 D8 "a password field must not be read aloud". `hunter2` is typed into each
/// `PasswordField` of the lock and onboarding screens, concealed and revealed; then no element
/// of the window exposes it: not the field's `accessible-value` (`search_api.rs:638`), and no
/// value, label, description or placeholder of any element, the inner `TextInput` among them.
/// Return then hands the typed text to the window's callback: the typing reached the field, so
/// the checks above see a field that holds the text. The macOS tree (the adapter's text runs) is
/// the manual check D8a.
fn password_field_hides_text_from_accessibility() -> Result<String, String> {
    let mut notes = Vec::new();

    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    type_text(&app, SECRET);
    notes.push(format!("lock: {}", assert_hidden(&app, &[&field])?));
    reveal(&app, &field)?;
    notes.push(format!(
        "lock revealed: {}",
        assert_hidden(&app, &[&field])?
    ));
    press(&app, Key::Return);
    if *unlocks.borrow() != [SECRET] {
        return Err(format!(
            "Return sent {:?}, not the typed text: the typing did not reach the field",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;

    let app = shown_window(Page::Onboarding);
    let setups = Rc::new(RefCell::new(Vec::<(String, String)>::new()));
    app.on_setup({
        let setups = Rc::clone(&setups);
        move |password, confirm| setups.borrow_mut().push((password.into(), confirm.into()))
    });
    let first = one_field(&app, "Master password")?;
    let second = one_field(&app, "Confirm master password")?;
    click(&app, &first);
    type_text(&app, SECRET);
    // Return in the first field moves to the confirmation.
    press(&app, Key::Return);
    type_text(&app, SECRET);
    notes.push(format!(
        "onboarding: {}",
        assert_hidden(&app, &[&first, &second])?
    ));
    press(&app, Key::Return);
    if *setups.borrow() != [(SECRET.to_owned(), SECRET.to_owned())] {
        return Err(format!(
            "Return sent {:?}, not the typed pair: the typing did not reach both fields",
            setups.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(format!(" ({})", notes.join("; ")))
}

/// R26: a `PasswordField` refuses ⌘C and ⌘X, concealed and revealed (the Slint `TextInput`
/// copies the plain text of a password input too, `items/text.rs` `copy_clipboard`); copying a
/// secret goes only through the controller's Copy action. The control case: ⌘V (the same ⌘ key
/// path) pastes into the field, so the refusal is the field's; Return then sends the whole
/// text, so ⌘X cut nothing.
fn password_field_refuses_copy() -> Result<String, String> {
    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    type_text(&app, SECRET);
    *clipboard_slot() = Some("-pasted".into());
    command(&app, "v");
    for state in ["concealed", "revealed"] {
        if state == "revealed" {
            reveal(&app, &field)?;
        }
        for key in ["c", "x"] {
            *clipboard_slot() = None;
            command(&app, "a");
            command(&app, key);
            if let Some(copied) = clipboard_slot().take() {
                return Err(format!("{state}, ⌘{key} put {copied:?} on the clipboard"));
            }
        }
    }
    press(&app, Key::Return);
    let expected = format!("{SECRET}-pasted");
    if *unlocks.borrow() != [expected.as_str()] {
        return Err(format!(
            "Return sent {:?}, not {expected:?}: ⌘V did not reach the field (then the refusal \
             proves nothing), or ⌘X cut text",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (⌘V pastes; concealed and revealed: ⌘C and ⌘X copy nothing)".into())
}

/// Relative luminance of an sRGB pixel (WCAG 2.x).
fn luminance(px: &[u8]) -> f64 {
    let lin = |c: u8| {
        let c = f64::from(c) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(px[0]) + 0.7152 * lin(px[1]) + 0.0722 * lin(px[2])
}

/// WCAG contrast ratio of two pixels.
fn contrast(a: &[u8], b: &[u8]) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// Every text and background pair of the `Theme` tokens keeps WCAG AA (4.5:1), in light and dark
/// (restyle Task 1). The mockups do not draw some dark values and the light banner values: they
/// are checked here.
fn theme_text_pairs_keep_contrast() -> Result<String, String> {
    let app = new_window();
    let mut checked = 0;
    for dark in [false, true] {
        app.invoke_set_dark(dark);
        let t = app.global::<Theme>();
        let px = |c: slint::Color| [c.red(), c.green(), c.blue()];
        let pairs: [(&str, slint::Color, &str, slint::Color); 22] = [
            ("text", t.get_text(), "bg", t.get_bg()),
            ("text", t.get_text(), "card", t.get_card()),
            ("text", t.get_text(), "field-bg", t.get_field_bg()),
            ("secondary", t.get_secondary(), "bg", t.get_bg()),
            ("secondary", t.get_secondary(), "sidebar", t.get_sidebar()),
            (
                "secondary",
                t.get_secondary(),
                "detail-bg",
                t.get_detail_bg(),
            ),
            ("secondary", t.get_secondary(), "card", t.get_card()),
            (
                "secondary",
                t.get_secondary(),
                "fill-subtle",
                t.get_fill_subtle(),
            ),
            ("secondary", t.get_secondary(), "toolbar", t.get_toolbar()),
            ("label", t.get_label(), "bg", t.get_bg()),
            ("label", t.get_label(), "card", t.get_card()),
            (
                "warning-text",
                t.get_warning_text(),
                "warning-bg",
                t.get_warning_bg(),
            ),
            (
                "warning-body",
                t.get_warning_body(),
                "warning-bg",
                t.get_warning_bg(),
            ),
            ("danger", t.get_danger(), "bg", t.get_bg()),
            ("danger", t.get_danger(), "fill-subtle", t.get_fill_subtle()),
            ("danger", t.get_danger(), "detail-bg", t.get_detail_bg()),
            (
                "accent-text",
                t.get_accent_text(),
                "accent-soft",
                t.get_accent_soft(),
            ),
            ("accent-text", t.get_accent_text(), "bg", t.get_bg()),
            (
                "accent-text",
                t.get_accent_text(),
                "detail-bg",
                t.get_detail_bg(),
            ),
            ("on-accent", t.get_on_accent(), "accent", t.get_accent()),
            // Task 12: the segmented control's faces (dark: the selected face is lighter than
            // the track).
            (
                "text",
                t.get_text(),
                "segment-selected",
                t.get_segment_selected(),
            ),
            (
                "label",
                t.get_label(),
                "segment-track",
                t.get_segment_track(),
            ),
        ];
        for (fg_name, fg, bg_name, bg) in pairs {
            let ratio = contrast(&px(fg), &px(bg));
            if ratio < 4.5 {
                return Err(format!(
                    "{fg_name} on {bg_name} in {} mode: {ratio:.2}:1, under 4.5:1",
                    if dark { "dark" } else { "light" }
                ));
            }
            checked += 1;
        }
    }
    Ok(format!("{checked} pairs at 4.5:1 or more"))
}

/// The text cursor of a focused, empty field is visible: Slint on macOS draws it in the
/// `selection-background-color` of the input (alpha forced to 1), not in the text color, so a
/// selection color close to the field made it invisible (user report, 2026-11-07). The blink
/// is on for this window: one frame with the cursor, one 500 ms later without it. The pixels
/// that differ are the cursor (the focus border does not blink), and its color needs a 3:1
/// contrast with the field behind it (WCAG 1.4.11), in both themes.
fn text_cursor_is_visible() -> Result<String, String> {
    CURSOR_CYCLE_MS.store(1000, Ordering::Relaxed);
    let outcome = (|| {
        let app = shown_window(Page::Lock);
        let field = one_field(&app, "Master password")?;
        click(&app, &field);
        let mut report = Vec::new();
        for (theme, dark) in [("light", false), ("dark", true)] {
            app.invoke_set_dark(dark);
            settle();
            let mut frames = Vec::new();
            for _ in 0..2 {
                // Half a cycle: the blink timer toggles the cursor once.
                CLOCK_MS.fetch_add(500, Ordering::Relaxed);
                slint::platform::update_timers_and_animations();
                let shot = app
                    .window()
                    .take_snapshot()
                    .map_err(|e| format!("take_snapshot failed: {e}"))?;
                frames.push(shot.as_bytes().to_vec());
            }
            let (a, b) = (&frames[0], &frames[1]);
            let (mut best, mut changed) = (0.0_f64, 0);
            for (pa, pb) in a.as_chunks::<4>().0.iter().zip(b.as_chunks::<4>().0) {
                if pa[..3] != pb[..3] {
                    changed += 1;
                    best = best.max(contrast(pa, pb));
                }
            }
            if changed == 0 {
                return Err(format!("{theme}: the two frames are the same: no blink"));
            }
            if best < 3.0 {
                return Err(format!(
                    "{theme}: the text cursor ({changed} pixels) has a contrast of {best:.2}:1 \
                     with the field, under 3:1"
                ));
            }
            report.push(format!("{theme} {best:.1}:1 ({changed} px)"));
        }
        app.hide().map_err(|e| e.to_string())?;
        Ok(format!(
            " (cursor against the field: {})",
            report.join(", ")
        ))
    })();
    CURSOR_CYCLE_MS.store(0, Ordering::Relaxed);
    outcome
}

/// R188: a `PasswordField` refuses undo (⌘Z, also ⌘⌥Z), concealed and revealed. Slint 1.18.1
/// panics in `TextInput::undo` and `redo` of a password input (the cursor of the history entry
/// is past the end of the shorter text), and a macOS secure field has no undo; a typed master
/// password must not come back either. Each case runs on a fresh field with one undo shortcut
/// at its end (the bare-undo cases: their text after the key is the proof, revealed; concealed
/// the unpatched field panics), then Return reads the text. The three crash sequences of the
/// defect end with a redo; their final text alone proves nothing (undo and redo cancel), they
/// only guard against the panic. The redo refusal (⌘⇧Z, "Z", and ⌘Y: a dead key on macOS in
/// Slint 1.18.1, `input.rs` has it for Windows only) is a guard that no key test can observe:
/// with undo refused, nothing fills the redo stack. The control: ⌘V pastes.
fn password_field_refuses_undo_and_redo() -> Result<String, String> {
    #[derive(Clone, Copy)]
    enum Step {
        Type,
        Erase,
        All,
        Back,
        One,
        Undo,
        UndoAlt,
        Redo,
    }
    let run = |steps: &[Step], reveal_first: bool| -> Result<String, String> {
        let app = shown_window(Page::Lock);
        let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
        app.on_unlock_password({
            let unlocks = Rc::clone(&unlocks);
            move |password| unlocks.borrow_mut().push(password.into())
        });
        let field = one_field(&app, "Master password")?;
        click(&app, &field);
        if reveal_first {
            reveal(&app, &field)?;
        }
        for step in steps {
            match step {
                Step::Type => type_text(&app, SECRET),
                Step::Erase => {
                    command(&app, "a");
                    press(&app, Key::Backspace);
                }
                Step::All => command(&app, "a"),
                Step::Back => {
                    press(&app, Key::Backspace);
                }
                Step::One => type_text(&app, "x"),
                Step::Undo => command(&app, "z"),
                Step::UndoAlt => {
                    // ⌘⌥Z: Slint maps control + "z" to Undo whatever alt is.
                    let window = app.window();
                    window.dispatch_event(WindowEvent::KeyPressed {
                        text: Key::Alt.into(),
                    });
                    command(&app, "z");
                    window.dispatch_event(WindowEvent::KeyReleased {
                        text: Key::Alt.into(),
                    });
                    settle();
                }
                Step::Redo => command_shift(&app, "z"),
            }
        }
        press(&app, Key::Return);
        let sent = unlocks.borrow_mut().pop();
        app.hide().map_err(|e| e.to_string())?;
        sent.ok_or_else(|| "Return sent nothing".to_owned())
    };
    let kept = &SECRET[..SECRET.len() - 2];
    use Step::*;
    let cases: [(&str, &[Step], &str); 7] = [
        ("type, erase, ⌘Z", &[Type, Erase, Undo], ""),
        ("type, Backspace x2, ⌘Z", &[Type, Back, Back, Undo], kept),
        ("type, ⌘A, type 1, ⌘Z", &[Type, All, One, Undo], "x"),
        ("type, erase, ⌘⌥Z", &[Type, Erase, UndoAlt], ""),
        // The crash sequences of the defect (guards).
        ("type, erase, ⌘Z, ⌘⇧Z", &[Type, Erase, Undo, Redo], ""),
        (
            "type, Backspace x2, ⌘Z, ⌘⇧Z",
            &[Type, Back, Back, Undo, Redo],
            kept,
        ),
        (
            "type, ⌘A, type 1, ⌘Z, ⌘⇧Z",
            &[Type, All, One, Undo, Redo],
            "x",
        ),
    ];
    for revealed in [false, true] {
        let state = if revealed { "revealed" } else { "concealed" };
        for (name, steps, expected) in cases {
            let sent = run(steps, revealed)?;
            if sent != expected {
                return Err(format!(
                    "{state}, {name}: Return sent {sent:?}, not {expected:?}"
                ));
            }
        }
    }
    // Control: ⌘V pastes in the same field.
    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    *clipboard_slot() = Some("-pasted".into());
    command(&app, "v");
    command(&app, "z");
    press(&app, Key::Return);
    if *unlocks.borrow() != ["-pasted"] {
        return Err(format!(
            "Return sent {:?}, not \"-pasted\": ⌘V did not reach the field, or ⌘Z undid it",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (concealed and revealed: ⌘Z and ⌘⌥Z change nothing; ⌘V pastes)".into())
}

/// R25: a new session (a lock) empties and conceals every mounted `PasswordField`, also when the
/// page stays the same. The bridge renders the session (the controller's epoch) into the
/// `Session` global; the field clears itself on its change.
fn password_field_clears_on_new_session() -> Result<String, String> {
    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    type_text(&app, SECRET);
    reveal(&app, &field)?;

    // What `render` does after `new_session()` (the page stays Lock).
    let session = app.global::<Session>();
    session.set_epoch(session.get_epoch() + 1);
    settle();

    let concealed = ElementHandle::find_by_accessible_label(&app, "Show password").count();
    if concealed != 1 {
        return Err(format!(
            "after the new session {concealed} \"Show password\" buttons: still revealed"
        ));
    }
    press(&app, Key::Return);
    if *unlocks.borrow() != [""] {
        return Err(format!(
            "after the new session Return sent {:?}: the field kept text",
            unlocks.borrow()
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(" (typed and revealed, then a new session: empty and concealed)".into())
}

/// One edit of the R177 histories.
#[derive(Clone, Copy, Debug)]
enum Edit {
    /// `SECRET`, typed.
    Type,
    /// ⌘A, then Backspace.
    Erase,
    /// ⌘Z.
    Undo,
    /// ⌘⇧Z.
    Redo,
}

fn edit(app: &AppWindow, step: Edit) {
    match step {
        Edit::Type => type_text(app, SECRET),
        Edit::Erase => {
            command(app, "a");
            press(app, Key::Backspace);
        }
        Edit::Undo => command(app, "z"),
        Edit::Redo => command_shift(app, "z"),
    }
}

/// The R177 histories: the edits before the new session, then the keys after it. The field is
/// empty before the new session in the first two (erased; undone, so the typing waits on the redo
/// stack), which is the case Slint's own clear misses; the third holds the typed text.
const HISTORIES: [(&[Edit], [Edit; 2]); 3] = [
    (&[Edit::Type, Edit::Erase], [Edit::Undo, Edit::Redo]),
    (&[Edit::Type, Edit::Undo], [Edit::Redo, Edit::Undo]),
    (&[Edit::Type], [Edit::Undo, Edit::Redo]),
];

/// R177 (Codex final review 1): no undo or redo history survives a new session in a text input
/// that the session empties. Slint 1.18.1 drops a `TextInput`'s undo and redo stacks only when an
/// outside set gives a text other than the input's own (`i-slint-core` `items/text.rs`
/// `align_to_text`), so the old clear (`input.text = ""`) of a field that was typed in and then
/// erased kept its history: ⌘Z after a lock gave the typed text back. For each history
/// (`HISTORIES`), the keys after the new session leave the field empty: the lock screen's
/// `PasswordField` (then Show and Return: Return sends the text; it refuses undo and redo, R188,
/// so its case no longer proves that the reset clears the history, but it still proves that a new
/// session empties and conceals the field: the type-only history needs the reset), and in an edit form a
/// `TextField`, a concealed `PasswordField` and a `TextArea` (read through the globals they are
/// bound to, after each key). The frame drawn right after the new session is the frame of the
/// empty field: the wipe's marker text is never drawn.
fn text_inputs_forget_their_history_on_new_session() -> Result<String, String> {
    let app = shown_window(Page::Lock);
    let unlocks = Rc::new(RefCell::new(Vec::<String>::new()));
    app.on_unlock_password({
        let unlocks = Rc::clone(&unlocks);
        move |password| unlocks.borrow_mut().push(password.into())
    });
    let field = one_field(&app, "Master password")?;
    click(&app, &field);
    let empty = app
        .window()
        .take_snapshot()
        .map_err(|e| format!("take_snapshot failed: {e}"))?;
    let session = app.global::<Session>();
    // Return empties the field, so each key after the new session has a run of its own.
    for (before, after) in HISTORIES {
        for step in after {
            for done in before {
                edit(&app, *done);
            }
            session.set_epoch(session.get_epoch() + 1);
            // Drawn before any settle: the change handlers of the new session run first.
            let drawn = app
                .window()
                .take_snapshot()
                .map_err(|e| format!("take_snapshot failed: {e}"))?;
            let differ = differing_pixels(empty.as_bytes(), drawn.as_bytes());
            if differ != 0 {
                return Err(format!(
                    "lock screen, {before:?}: the frame after the new session differs from the \
                     empty field in {differ} pixels"
                ));
            }
            settle();
            edit(&app, step);
            reveal(&app, &field)?;
            press(&app, Key::Return);
            let sent = unlocks.borrow_mut().pop();
            if sent.as_deref() != Some("") {
                return Err(format!(
                    "lock screen, {before:?}, then a new session and {step:?}: Return sent {sent:?}"
                ));
            }
        }
    }
    app.hide().map_err(|e| e.to_string())?;

    let app = shown_window(Page::Main);
    bridge::render_main(&app, &with_detail(2, card_detail()));
    bridge::render_edit(
        &app,
        Some(&EditForm::new(
            vault_id(1),
            Some(entry_id(2)),
            None,
            KindForm::Card(Default::default()),
        )),
        None,
        None,
    );
    settle();
    let edit_state = app.global::<EditState>();
    type Read = fn(&EditState<'_>) -> SharedString;
    let fields: [(&str, Read); 3] = [
        ("Title", |e| e.get_title()),
        ("Number", |e| e.get_number()),
        ("Notes", |e| e.get_notes()),
    ];
    let session = app.global::<Session>();
    for (label, read) in fields {
        let field = one_field(&app, label)?;
        for (before, after) in HISTORIES {
            click(&app, &field);
            for step in before {
                edit(&app, *step);
            }
            session.set_epoch(session.get_epoch() + 1);
            settle();
            for step in after {
                edit(&app, step);
                let left = read(&edit_state);
                if !left.is_empty() {
                    app.hide().map_err(|e| e.to_string())?;
                    return Err(format!(
                        "{label}, {before:?}, then a new session and {step:?}: the field holds \
                         {left:?}"
                    ));
                }
            }
        }
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(
        " (lock screen; Title, Number, Notes: typed, erased or undone, then a new session: ⌘Z and \
        ⌘⇧Z leave each empty; nothing drawn)"
            .into(),
    )
}

/// A new window whose drawn menu bar is hidden (Task 11): this platform has no native menu bar,
/// so Slint would draw one at the top of the window; on macOS the menu is in the system menu bar
/// and the window's content starts at its top. The menu's shortcuts still work.
fn new_window() -> AppWindow {
    let app = AppWindow::new().expect("AppWindow::new");
    app.set_menu_bar_visible(false);
    app
}

/// A shown window of the snapshot size on `page`, in light mode, settled.
fn shown_window(page: Page) -> AppWindow {
    let app = new_window();
    app.window()
        .dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: SCALE,
        });
    app.window()
        .set_size(slint::LogicalSize::new(WIDTH, HEIGHT));
    app.set_page(page);
    app.invoke_set_dark(false);
    app.show().expect("show the headless window");
    settle();
    app
}

/// `shown_window` at the logical size `width` x `height`.
fn sized_window(page: Page, width: f32, height: f32) -> AppWindow {
    let app = shown_window(page);
    app.window()
        .set_size(slint::LogicalSize::new(width, height));
    settle();
    app
}

/// The one element labelled `label`; it must be a text input. An element with the role `none`
/// (a visible caption over a field, Task 6) is not in the accessibility tree and does not count.
fn one_field(app: &AppWindow, label: &str) -> Result<ElementHandle, String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, label)
        .filter(|e| e.accessible_role() != Some(AccessibleRole::None))
        .collect();
    let [field] = found.as_slice() else {
        return Err(format!(
            "{} elements are labelled {label:?}, expected one (no element at all: was the UI \
             built with the debug info of build.rs?)",
            found.len()
        ));
    };
    if field.accessible_role() != Some(AccessibleRole::TextInput) {
        return Err(format!(
            "{label:?} has the role {:?}, not a text input",
            field.accessible_role()
        ));
    }
    Ok(field.clone())
}

/// No element of `app` exposes `SECRET`; each of `fields` has a value without it; and every
/// `TextInput` of the window is the inner input of one of `fields` (the lock and onboarding pages
/// have no other input). Returns a note: the value of each field, and what the inner `TextInput`s
/// expose.
fn assert_hidden(app: &AppWindow, fields: &[&ElementHandle]) -> Result<String, String> {
    let note = assert_fields_hidden(app, fields)?;
    let inputs = ElementHandle::find_by_element_type_name(app, "TextInput").count();
    if inputs != fields.len() {
        return Err(format!(
            "{inputs} TextInput elements for {} fields",
            fields.len()
        ));
    }
    Ok(note)
}

/// `assert_hidden` for password fields on a page with other inputs (Task 11 review M6: the three
/// fields of "Change master password" over the main window): no element exposes `SECRET`, each
/// field's value is without it, and each field has exactly one inner `TextInput`, with the role
/// `none` and no value (the field is the accessible node).
fn assert_fields_hidden(app: &AppWindow, fields: &[&ElementHandle]) -> Result<String, String> {
    let mut values = Vec::new();
    for field in fields {
        let value = field.accessible_value();
        if value.as_ref().is_some_and(|v| v.contains(SECRET)) {
            return Err(format!(
                "the accessible value of {:?} is {value:?}",
                field.accessible_label()
            ));
        }
        values.push(format!("{:?}", value.as_deref()));
    }
    let elements = app.root_element().query_descendants().find_all();
    for element in &elements {
        let exposed = [
            ("value", element.accessible_value()),
            ("label", element.accessible_label()),
            ("description", element.accessible_description()),
            ("placeholder", element.accessible_placeholder_text()),
        ];
        for (what, text) in exposed {
            if text.as_ref().is_some_and(|t| t.contains(SECRET)) {
                return Err(format!(
                    "the accessible {what} of element {:?} ({:?}) holds the typed text",
                    element.id(),
                    element.type_name()
                ));
            }
        }
    }
    let mut inner = 0;
    for field in fields {
        let inputs = field
            .query_descendants()
            .match_type_name("TextInput")
            .find_all();
        let [input] = inputs.as_slice() else {
            return Err(format!(
                "{} inner TextInput elements in {:?}",
                inputs.len(),
                field.accessible_label()
            ));
        };
        if input.accessible_role() != Some(AccessibleRole::None)
            || input.accessible_value().is_some()
        {
            return Err(format!(
                "an inner TextInput is accessible itself: role {:?}, value {:?}",
                input.accessible_role(),
                input.accessible_value()
            ));
        }
        inner += 1;
    }
    Ok(format!(
        "field values {}, {} elements without the text, {inner} inner TextInput with role none and \
         no value",
        values.join(" "),
        elements.len()
    ))
}

/// Clicks the reveal button of `field` ("Show password", its accessible default action), then
/// checks that it now reads "Hide password".
fn reveal(app: &AppWindow, field: &ElementHandle) -> Result<(), String> {
    let show: Vec<_> = field
        .query_descendants()
        .match_predicate(|e| e.accessible_label().as_deref() == Some("Show password"))
        .find_all();
    let [show] = show.as_slice() else {
        return Err(format!(
            "{} \"Show password\" buttons in the field",
            show.len()
        ));
    };
    show.invoke_accessible_default_action();
    settle();
    let hide = ElementHandle::find_by_accessible_label(app, "Hide password").count();
    if hide != 1 {
        return Err(format!("{hide} \"Hide password\" buttons after the click"));
    }
    Ok(())
}

/// `click` on an element of a popup whose top left corner is at `origin` in the window (the
/// testing backend gives an element of a popup its position inside the popup).
fn click_in(app: &AppWindow, origin: LogicalPosition, element: &ElementHandle) {
    let at = element.absolute_position();
    let position = LogicalPosition::new(
        origin.x + at.x + 12.0,
        origin.y + at.y + element.size().height / 2.0,
    );
    let button = PointerEventButton::Left;
    let window = app.window();
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed { position, button });
    window.dispatch_event(WindowEvent::PointerReleased { position, button });
    settle();
}

/// A left click 12 px inside the left edge of `element`, at half its height.
fn click(app: &AppWindow, element: &ElementHandle) {
    let at = element.absolute_position();
    let position = LogicalPosition::new(at.x + 12.0, at.y + element.size().height / 2.0);
    let button = PointerEventButton::Left;
    let window = app.window();
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed { position, button });
    window.dispatch_event(WindowEvent::PointerReleased { position, button });
    settle();
}

fn key(app: &AppWindow, text: impl Into<SharedString>) {
    let text = text.into();
    app.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    app.window()
        .dispatch_event(WindowEvent::KeyReleased { text });
}

fn type_text(app: &AppWindow, text: &str) {
    for c in text.chars() {
        key(app, SharedString::from(c.to_string()));
    }
    settle();
}

fn press(app: &AppWindow, k: Key) {
    key(app, k);
    settle();
}

/// ⌘ + `letter`: Slint's `control` modifier is ⌘ on macOS (the winit backend swaps them).
fn command(app: &AppWindow, letter: &str) {
    let window = app.window();
    window.dispatch_event(WindowEvent::KeyPressed {
        text: Key::Control.into(),
    });
    key(app, letter);
    window.dispatch_event(WindowEvent::KeyReleased {
        text: Key::Control.into(),
    });
    settle();
}

/// ⌘⇧ + `letter` (⌘⇧Z: Redo).
fn command_shift(app: &AppWindow, letter: &str) {
    let window = app.window();
    window.dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    command(app, letter);
    window.dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    settle();
}

// ------------------------------------------------------------------------ Task 8: folders

/// The Folder picker of an item of "Personal" in `two_vaults_vm`.
fn personal_folders() -> Vec<FolderChoice> {
    vec![
        FolderChoice {
            folder: None,
            label: "No folder".into(),
        },
        FolderChoice {
            folder: Some(entry_id(10)),
            label: "Dev".into(),
        },
        FolderChoice {
            folder: Some(entry_id(11)),
            label: "Finance".into(),
        },
    ]
}

/// "Personal" with two folders, "Work" with one; the folder "Dev" is selected and lists its two
/// items.
fn folders_vm() -> MainVm {
    let (personal, work) = (vault_id(1), vault_id(2));
    MainVm {
        sidebar: [
            row(RowKey::Vault(personal), "Personal", 5, 0),
            row(RowKey::Folder(personal, entry_id(10)), "Dev", 2, 1),
            row(RowKey::Folder(personal, entry_id(11)), "Finance", 1, 1),
            row(RowKey::NoFolder(personal), "No folder", 2, 1),
            row(RowKey::Vault(work), "Work", 3, 0),
            row(RowKey::Folder(work, entry_id(12)), "Ops", 1, 1),
            row(RowKey::NoFolder(work), "No folder", 2, 1),
        ]
        .into_iter()
        .chain(kinds([1, 0, 0, 0, 0, 1]))
        .collect(),
        selected: vec![RowKey::Folder(personal, entry_id(10))],
        list_place: "Dev".into(),
        list_count: "2 items".into(),
        rows: vec![
            entry(
                personal,
                3,
                Kind::Secret,
                "Deploy secrets",
                "env file, keystore",
            ),
            entry(personal, 4, Kind::Login, "GitHub", "your-handle"),
        ],
        selected_entry: None,
        can_create: true,
        auto_lock_line: "Auto-lock after 15 min".into(),
        ..two_vaults_vm()
    }
}

/// "GitHub" shown with "Move to vault…", and a third vault "Family".
fn move_vm() -> MainVm {
    let mut vm = with_detail(
        4,
        DetailVm {
            can_move: true,
            ..login_detail()
        },
    );
    let family = vault_id(3);
    let at = vm
        .sidebar
        .iter()
        .position(|r| matches!(r.key, RowKey::Kind(_)))
        .unwrap_or(vm.sidebar.len());
    vm.sidebar.splice(
        at..at,
        [
            row(RowKey::Vault(family), "Family", 4, 0),
            row(RowKey::NoFolder(family), "No folder", 4, 1),
        ],
    );
    vm
}

/// The confirmation of the move of "GitHub" from "Personal" to "Work" (the brief's text).
const MOVE_TEXT: &str = "Move “GitHub” to Work? This re-encrypts the item under the other \
                         vault's key and changes which devices hold it. After sync, devices that \
                         hold only Personal normally no longer show the item. Earlier versions \
                         stay in Personal's history.";

/// The one sidebar row labelled `label` (its accessible button).
fn sidebar_row_element(app: &AppWindow, label: &str) -> Result<ElementHandle, String> {
    one_button(app, label)
}

/// The middle of `element`, in window coordinates.
fn center(element: &ElementHandle) -> LogicalPosition {
    let at = element.absolute_position();
    let size = element.size();
    LogicalPosition::new(at.x + size.width / 2.0, at.y + size.height / 2.0)
}

/// The pointer moves over the middle of `element`.
fn hover(app: &AppWindow, element: &ElementHandle) {
    app.window().dispatch_event(WindowEvent::PointerMoved {
        position: center(element),
    });
    settle();
}

/// The in-window drag of the headless window (no native drag: `start_drag` of its window adapter
/// is the default `false`): press on `from`, a move sideways past the 8 px threshold (the list
/// cannot scroll sideways, so it does not take the gesture), a move over `to`, release there.
fn drag(app: &AppWindow, from: &ElementHandle, to: &ElementHandle) {
    let (start, end) = (center(from), center(to));
    let past = LogicalPosition::new(start.x - 20.0, start.y);
    let button = PointerEventButton::Left;
    let window = app.window();
    window.dispatch_event(WindowEvent::PointerMoved { position: start });
    window.dispatch_event(WindowEvent::PointerPressed {
        position: start,
        button,
    });
    window.dispatch_event(WindowEvent::PointerMoved { position: past });
    window.dispatch_event(WindowEvent::PointerMoved { position: end });
    window.dispatch_event(WindowEvent::PointerReleased {
        position: end,
        button,
    });
    settle();
}

type Job = Box<dyn FnOnce() + Send>;

/// The `UiPost` of a harness case whose completions must apply: the case runs each closure.
struct ChannelPost(mpsc::Sender<Job>);

impl UiPost for ChannelPost {
    fn post(&self, f: Job) {
        let _ = self.0.send(f);
    }
}

/// The controller behind `ctl` (`AppController::guard` is crate-private).
fn lock(ctl: &Mutex<Ctl>) -> std::sync::MutexGuard<'_, Ctl> {
    ctl.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs the posted closures until `cond` holds for the controller, for at most 5 s.
fn run_until(
    jobs: &mpsc::Receiver<Job>,
    ctl: &Mutex<Ctl>,
    mut cond: impl FnMut(&Ctl) -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        while let Ok(job) = jobs.try_recv() {
            job();
        }
        if cond(&lock(ctl)) {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        if let Ok(job) = jobs.recv_timeout(left.min(Duration::from_millis(50))) {
            job();
        }
    }
}

/// R71: a list row dropped on a folder row of the sidebar files the item there, through the
/// bridge's own drop handlers (`bridge::install_drop_callbacks`) on a real controller: first by
/// the callbacks (`can-drop-entry`, `drop-entry`), then by the drag gesture itself. A payload
/// that is not exactly a row key, a row that is not a folder of the item's vault, and the folder
/// the item is in now take no drop, and a refused drop writes nothing.
fn drop_on_folder_through_callbacks() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let e = |e: p2pass_desktop::core_api::Error| e.to_string();
    let work = core.vault().create("Work").map_err(e)?;
    let home = core.vault().create("Home").map_err(e)?;
    let folder = |name: &str| Entry::new(EntryBody::Folder(Folder { name: name.into() }));
    let (dev, family) = (folder("Dev"), folder("Family"));
    let bank = bank_login();
    let visa = Entry::new(EntryBody::Card(Card {
        title: "Visa".into(),
        holder: "A".into(),
        number: "4111111111111111".into(),
        expiry: "12/30".into(),
        cvv: "123".into(),
        notes: String::new(),
    }));
    for item in [&dev, &bank, &visa] {
        core.entry().save(work, item).map_err(e)?;
    }
    core.entry().save(home, &family).map_err(e)?;
    let ctl = Arc::new(Mutex::new(c));
    let handle = rt.handle();
    // The vault list and the list of "Work", as the loads give them.
    AppController::run_followups(&ctl, &handle, vec![Followup::ReloadAll]);
    if !run_until(&jobs, &ctl, |c| c.reads().vaults > 0 && c.reads().idle) {
        return Err("the vault list did not load".into());
    }
    AppController::select_row(&ctl, &handle, RowKey::Vault(work));
    if !run_until(&jobs, &ctl, |c| c.ui.rows.len() == 2 && c.reads().idle) {
        return Err("the list of Work did not load".into());
    }
    let app = shown_window(Page::Main);
    bridge::install_drop_callbacks(&app, &ctl, &handle);
    bridge::render(&app, &lock(&ctl));
    settle();

    let main = app.global::<MainState>();
    let key = |entry: &Entry| format!("{}:{}", work.to_hex(), entry.entry_id.to_hex());
    let text = |t: &str| DataTransfer::from(SharedString::from(t));
    let dev_row: SharedString = RowKey::Folder(work, dev.entry_id).token().into();
    let payload = main.invoke_entry_drag_data(key(&bank).into());
    if payload.plain_text().ok().as_deref() != Some(key(&bank).as_str()) {
        return Err("the payload of a row is not its key".into());
    }
    if !main.invoke_entry_drag_data("nonsense".into()).is_empty() {
        return Err("a key that is not one gives a payload".into());
    }
    if !main.invoke_can_drop_entry(text(&key(&bank)), dev_row.clone()) {
        return Err("a folder of the item's vault refuses the drop".into());
    }
    let short = format!("{}:{}", work.to_hex(), &bank.entry_id.to_hex()[..30]);
    let refused = [
        (
            text(&key(&bank)),
            RowKey::Folder(home, family.entry_id).token(),
            "a folder of another vault",
        ),
        (
            text(&key(&bank)),
            RowKey::NoFolder(work).token(),
            "the folder it is in now",
        ),
        (
            text(&key(&bank)),
            RowKey::Vault(work).token(),
            "a vault row",
        ),
        (
            text(&key(&bank)),
            "garbage".to_owned(),
            "a row key that does not parse",
        ),
        (
            text(&key(&bank).to_uppercase()),
            dev_row.to_string(),
            "uppercase hex",
        ),
        (
            text(&format!("{}0", key(&bank))),
            dev_row.to_string(),
            "one character more",
        ),
        (text(&short), dev_row.to_string(), "a short id"),
        (text("nonsense"), dev_row.to_string(), "another text"),
        (
            DataTransfer::default(),
            dev_row.to_string(),
            "an empty payload",
        ),
    ];
    for (data, row, why) in refused.iter().cloned() {
        if main.invoke_can_drop_entry(data, row.into()) {
            return Err(format!("{why}: the drop is taken"));
        }
    }
    let saves = lock(&ctl).entry_stats().saves;
    for (data, row, _) in refused {
        main.invoke_drop_entry(data, row.into());
    }
    // A refused drop dispatches nothing: one drain of what was posted, then the counts.
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    let stored = |entry: &Entry| {
        core.entry()
            .get(work, entry.entry_id)
            .ok()
            .map(|x| x.folder)
    };
    if lock(&ctl).entry_stats().saves != saves || stored(&bank) != Some(None) {
        return Err("a refused drop wrote".into());
    }

    // Through the callback.
    main.invoke_drop_entry(text(&key(&bank)), dev_row.clone());
    if !run_until(&jobs, &ctl, |c| c.entry_stats().saves > saves) {
        return Err("the drop did not save".into());
    }
    if stored(&bank) != Some(Some(dev.entry_id)) {
        return Err(format!("after the drop the item is in {:?}", stored(&bank)));
    }

    // The gesture: the row "Visa" onto the folder row "Dev".
    let rows: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Visa")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::ListItem))
        .collect();
    let [visa_row] = rows.as_slice() else {
        return Err(format!("{} list rows labelled \"Visa\"", rows.len()));
    };
    drag(&app, visa_row, &sidebar_row_element(&app, "Dev")?);
    let gesture = run_until(&jobs, &ctl, |c| c.entry_stats().saves > saves + 1);
    let filed = stored(&visa);
    app.hide().map_err(|e| e.to_string())?;
    drop(ctl);
    drop(rt);
    if !gesture || filed != Some(Some(dev.entry_id)) {
        return Err(format!(
            "the drag gesture did not file the item (saved: {gesture}, folder {filed:?})"
        ));
    }
    Ok(
        " (payload = row key; 9 refused payloads and rows write nothing; drop-entry and the \
        in-window drag gesture each file the item)"
            .into(),
    )
}

/// R50 (R36 extended) for Task 8: the folder sheet (with a typed name), the target picker of
/// "Move to vault…" and the Folder picker of a form live in the `MainState` and `EditState`
/// globals. After a lock, `render` leaves every string of them blank and every model empty, and
/// no element of the window exposes a folder, vault or item name.
fn folder_sheets_clear_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, core) = real_controller(dir.path())?;
    let e = |e: p2pass_desktop::core_api::Error| e.to_string();
    let work = core.vault().create("Work").map_err(e)?;
    let home = core.vault().create("Home").map_err(e)?;
    let dev = Entry::new(EntryBody::Folder(Folder { name: "Dev".into() }));
    let bank = bank_login();
    core.entry().save(work, &dev).map_err(e)?;
    core.entry().save(work, &bank).map_err(e)?;
    let view = |id: VaultId, name: &str, folders: Vec<FolderSummary>| VaultView {
        summary: VaultSummary {
            id,
            name: name.into(),
            entry_count: 1,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders,
        no_folder: 1,
        others: false,
    };
    c.ui.vaults = vec![
        view(home, "Home", Vec::new()),
        view(
            work,
            "Work",
            vec![FolderSummary {
                id: dev.entry_id,
                name: "Dev".into(),
                entry_count: 0,
            }],
        ),
    ];
    c.ui.selected_vault = Some(work);
    c.ui.rows = vec![summary_of(work, &bank)];

    // The rename sheet, typed into.
    c.open_rename_folder(work, dev.entry_id);
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let main = app.global::<MainState>();
    if !main.get_folder_sheet_open() || main.get_folder_sheet_name() != "Dev" {
        return Err("the rename sheet does not show the folder's name".into());
    }
    click(&app, &one_field(&app, "Folder name")?);
    command(&app, "a");
    type_text(&app, "Dev typed");
    // The Folder picker of a form, and the target picker over it.
    c.ui.edit = Some(EditForm::new(
        work,
        Some(bank.entry_id),
        Some(dev.entry_id),
        KindForm::Login(LoginForm {
            title: "Bank".into(),
            ..LoginForm::default()
        }),
    ));
    c.ui.move_sheet = Some(MoveSheet {
        from: work,
        entry: bank.entry_id,
        title: "Bank".into(),
    });
    bridge::render(&app, &c);
    settle();
    let edit = app.global::<EditState>();
    if edit.get_folders().row_count() != 2
        || edit.get_folder_index() != 1
        || main.get_move_targets().row_count() != 1
        || !main.get_move_text().contains("Bank")
    {
        return Err("the pickers do not show the folders and the other vault".into());
    }

    c.lock();
    bridge::render(&app, &c);
    settle();
    let mut left: Vec<String> = [
        ("folder sheet title", main.get_folder_sheet_title()),
        ("folder sheet name", main.get_folder_sheet_name()),
        ("folder sheet error", main.get_folder_sheet_error()),
        ("move text", main.get_move_text()),
    ]
    .into_iter()
    .filter(|(_, text)| !text.is_empty())
    .map(|(what, text)| format!("{what} {text:?}"))
    .collect();
    for (what, on) in [
        ("an open folder sheet", main.get_folder_sheet_open()),
        ("a busy folder sheet", main.get_folder_sheet_busy()),
        ("an open move sheet", main.get_move_open()),
    ] {
        if on {
            left.push(what.into());
        }
    }
    let targets = main.get_move_targets().row_count();
    if targets > 0 {
        left.push(format!("{targets} move targets"));
    }
    left.extend(entry_data_left(&app));
    let exposed = exposing(&app, &["Dev", "typed", "Bank", "Home", "Work"]);
    if exposed > 0 {
        left.push(format!("{exposed} elements that expose a name"));
    }
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !left.is_empty() {
        return Err(format!(
            "after the lock the window still holds: {}",
            left.join(", ")
        ));
    }
    Ok(
        " (a typed rename sheet, the move picker and a form's Folder picker, then a lock: all \
        empty)"
            .into(),
    )
}

/// Each new control of Task 8 calls its callback with the right argument: the hidden row actions
/// (in the accessibility tree), a real click on a vault row's "…" and Return on its "New folder…"
/// (its action, not the row's select; Task 9 moved it into the menu), "Move to vault…", a target
/// of the picker, Save and Cancel of the folder sheet, and a choice of the Folder picker.
fn folder_actions_reach_their_callbacks() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let shown = MainVm {
        selected_entry: Some(entry_id(4)),
        detail: Some(DetailVm {
            can_move: true,
            ..login_detail()
        }),
        ..folders_vm()
    };
    bridge::render_main(&app, &shown);
    settle();
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let log = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |arg: SharedString| calls.borrow_mut().push(format!("{prefix} {arg}"))
    };
    let mark = |what: &'static str| {
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push(what.to_owned())
    };
    let main = app.global::<MainState>();
    main.on_select_row(log("select"));
    main.on_new_folder(log("new-folder"));
    main.on_rename_folder(log("rename"));
    main.on_delete_folder(log("delete"));
    main.on_move_target_chosen(log("target"));
    main.on_save_folder(log("save"));
    main.on_cancel_folder(mark("cancel-folder"));
    app.global::<DetailState>()
        .on_move_to_vault(mark("move-to-vault"));
    app.global::<EditState>().on_pick_folder(log("pick"));

    // Task 9 (R87): "New folder…" is the first choice of the vault row's menu.
    one_button(&app, "Actions for Personal")?.invoke_accessible_default_action();
    settle();
    one_button(&app, "New folder…")?.invoke_accessible_default_action();
    settle();
    for item in ["Rename folder…", "Delete folder…"] {
        one_button(&app, "Actions for Dev")?.invoke_accessible_default_action();
        settle();
        one_button(&app, item)?.invoke_accessible_default_action();
        settle();
    }
    // A real click on the "…" of "Work", then Return on its first choice, "New folder…": the new
    // folder only, no select of the row.
    hover(&app, &sidebar_row_element(&app, "Work")?);
    click(&app, &one_button(&app, "Actions for Work")?);
    press(&app, Key::Return);
    one_button(&app, "Move to vault…")?.invoke_accessible_default_action();

    bridge::render_main(
        &app,
        &MainVm {
            move_sheet: Some(MoveSheetVm {
                text: "Move “GitHub” to:".into(),
                targets: vec![MoveTarget {
                    vault: vault_id(2),
                    label: "Work".into(),
                }],
            }),
            ..shown.clone()
        },
    );
    settle();
    one_button(&app, "Move to Work")?.invoke_accessible_default_action();

    bridge::render_main(
        &app,
        &MainVm {
            folder_sheet: Some(FolderSheetVm {
                title: "New folder".into(),
                name: String::new(),
                error: None,
                busy: false,
            }),
            ..shown.clone()
        },
    );
    settle();
    click(&app, &one_field(&app, "Folder name")?);
    type_text(&app, "Ops");
    one_button(&app, "Save")?.invoke_accessible_default_action();
    one_button(&app, "Cancel")?.invoke_accessible_default_action();

    bridge::render_main(&app, &shown);
    bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
    bridge::render_folder_picker(&app, &personal_folders(), 1);
    settle();
    let pickers: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Folder")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Combobox))
        .collect();
    let [picker] = pickers.as_slice() else {
        return Err(format!("{} Folder pickers", pickers.len()));
    };
    if picker.accessible_value().as_deref() != Some("Dev") {
        return Err(format!("the picker shows {:?}", picker.accessible_value()));
    }
    picker.invoke_accessible_default_action();
    settle();
    let finance: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Finance")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::RadioButton))
        .collect();
    let [finance] = finance.as_slice() else {
        return Err(format!("{} \"Finance\" choices", finance.len()));
    };
    finance.invoke_accessible_default_action();
    app.hide().map_err(|e| e.to_string())?;

    let (personal, work) = (vault_id(1), vault_id(2));
    let dev = RowKey::Folder(personal, entry_id(10)).token();
    let expected = [
        format!("new-folder {}", RowKey::Vault(personal).token()),
        format!("rename {dev}"),
        format!("delete {dev}"),
        format!("new-folder {}", RowKey::Vault(work).token()),
        "move-to-vault".into(),
        format!("target {}", work.to_hex()),
        "save Ops".into(),
        "cancel-folder".into(),
        format!("pick {}", entry_id(11).to_hex()),
    ];
    if *calls.borrow() != expected {
        return Err(format!("calls {:?}, expected {expected:?}", calls.borrow()));
    }
    Ok(
        " (New folder ×2, Rename, Delete, a click on \"…\" and Return on \"New folder…\" without a \
        select, Move to vault…, a target, Save, Cancel, a Folder choice)"
            .into(),
    )
}

/// R82: each popup works with the keyboard alone, through real key events: a click on its button
/// opens it with the keyboard in it; Escape closes it with no choice and gives the keyboard back
/// to the button; Space on the button opens it again; Down moves to the next choice and Return
/// chooses it. The folder menu of a sidebar row, the vault menu of a vault row and the "+" menu of
/// the sidebar (Task 9), the Folder picker of a form and the new-item menu; and the target list
/// of "Move to vault…", which has the keyboard when its sheet opens.
fn popups_work_with_the_keyboard() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let shown = MainVm {
        selected_entry: Some(entry_id(4)),
        detail: Some(login_detail()),
        ..folders_vm()
    };
    bridge::render_main(&app, &shown);
    settle();
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let log = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |arg: SharedString| calls.borrow_mut().push(format!("{prefix} {arg}"))
    };
    let main = app.global::<MainState>();
    main.on_select_row(log("select"));
    main.on_rename_folder(log("rename"));
    main.on_delete_folder(log("delete"));
    main.on_new_entry({
        let calls = Rc::clone(&calls);
        move |kind| calls.borrow_mut().push(format!("new {kind}"))
    });
    main.on_invite_device(log("invite"));
    main.on_open_join({
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push("open-join".into())
    });
    main.on_move_target_chosen(log("target"));
    main.on_cancel_move({
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push("cancel-move".into())
    });
    app.global::<EditState>().on_pick_folder(log("pick"));
    // The popup's first choice shows: `label` with `role` (a sidebar row can have the same name).
    let shows = |(label, role): (&str, AccessibleRole)| {
        ElementHandle::find_by_accessible_label(&app, label)
            .any(|e| e.accessible_role() == Some(role))
    };
    // Click, Escape, Space, Down, Return on a popup whose first choice is `first`.
    let operate = |what: &str, opener: &ElementHandle, first: (&str, AccessibleRole)| {
        click(&app, opener);
        if !shows(first) {
            return Err(format!("{what}: the click did not open it"));
        }
        press(&app, Key::Escape);
        if shows(first) {
            return Err(format!("{what}: Escape did not close it"));
        }
        key(&app, " ");
        settle();
        if !shows(first) {
            return Err(format!("{what}: Space on its button did not open it again"));
        }
        press(&app, Key::DownArrow);
        press(&app, Key::Return);
        if shows(first) {
            return Err(format!("{what}: Return did not close it"));
        }
        Ok::<(), String>(())
    };

    operate(
        "the folder menu",
        &one_button(&app, "Actions for Dev")?,
        ("Rename folder…", AccessibleRole::Button),
    )?;
    // Task 9 (R87): the vault row's menu and the "+" menu of the sidebar.
    operate(
        "the vault menu",
        &one_button(&app, "Actions for Personal")?,
        ("New folder…", AccessibleRole::Button),
    )?;
    operate(
        "the add menu",
        &one_button(&app, "Add a vault")?,
        ("New vault…", AccessibleRole::Button),
    )?;
    operate(
        "the new-item menu",
        &one_button(&app, "New item")?,
        ("New Login", AccessibleRole::Button),
    )?;
    bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
    bridge::render_folder_picker(&app, &personal_folders(), 1);
    settle();
    let pickers: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Folder")
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Combobox))
        .collect();
    let [picker] = pickers.as_slice() else {
        return Err(format!("{} Folder pickers", pickers.len()));
    };
    operate(
        "the Folder picker",
        picker,
        ("No folder", AccessibleRole::RadioButton),
    )?;

    // The target list: the keyboard is in it when the sheet opens.
    bridge::render_main(
        &app,
        &MainVm {
            move_sheet: Some(MoveSheetVm {
                text: "Move “GitHub” to:".into(),
                targets: vec![
                    MoveTarget {
                        vault: vault_id(2),
                        label: "Work".into(),
                    },
                    MoveTarget {
                        vault: vault_id(3),
                        label: "Family".into(),
                    },
                ],
            }),
            ..shown.clone()
        },
    );
    settle();
    press(&app, Key::Escape);
    press(&app, Key::DownArrow);
    press(&app, Key::Return);
    app.hide().map_err(|e| e.to_string())?;

    let expected = [
        format!(
            "delete {}",
            RowKey::Folder(vault_id(1), entry_id(10)).token()
        ),
        format!("invite {}", RowKey::Vault(vault_id(1)).token()),
        "open-join".to_owned(),
        "new 4".to_owned(),
        format!("pick {}", entry_id(11).to_hex()),
        "cancel-move".into(),
        format!("target {}", vault_id(3).to_hex()),
    ];
    if *calls.borrow() != expected {
        return Err(format!("calls {:?}, expected {expected:?}", calls.borrow()));
    }
    Ok(
        " (folder menu, vault menu, add menu, new-item menu, Folder picker: click, Escape, Space, \
        Down, Return; the move targets: Escape, Down, Return)"
            .into(),
    )
}

/// R83: a name from another device can be 512 bytes of lines (`"A\n"` × 256). At the minimum
/// window size the sheets stay inside the window: the folder delete and the move confirmations
/// keep Cancel and their button in the window, a real click on the button reaches its callback,
/// and the end of the text (the warning after the name) scrolls into view above the buttons; the
/// move picker with that name keeps its Cancel in the window.
fn long_names_keep_sheet_buttons_in_the_window() -> Result<String, String> {
    let (width, height) = (860.0, 520.0);
    let app = shown_window(Page::Main);
    app.window()
        .set_size(slint::LogicalSize::new(width, height));
    settle();
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let main = app.global::<MainState>();
    main.on_confirm_accepted({
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push("confirm".into())
    });
    let inside = |label: &str| -> Result<ElementHandle, String> {
        let button = one_button(&app, label)?;
        let (at, size) = (button.absolute_position(), button.size());
        if at.y < 0.0 || at.y + size.height > height || at.x < 0.0 || at.x + size.width > width {
            return Err(format!(
                "{label:?} is outside the {width}x{height} window: at {at:?}, size {size:?}"
            ));
        }
        Ok(button)
    };
    let name = "A\n".repeat(256);
    let confirmations = [
        (
            "Delete folder",
            format!("Delete folder “{name}”? Its items move to No folder."),
            "Delete",
        ),
        (
            "Move to vault",
            format!(
                "Move “{name}” to Work? This re-encrypts the item under the other vault's key \
                 and changes which devices hold it. After sync, devices that hold only Personal \
                 normally no longer show the item. Earlier versions stay in Personal's history."
            ),
            "Move",
        ),
    ];
    for (title, text, button) in confirmations {
        bridge::render_main(
            &app,
            &MainVm {
                confirm: Some(ConfirmVm {
                    title: title.into(),
                    text: text.clone(),
                    confirm: button.into(),
                    cancel: "Cancel".into(),
                }),
                ..folders_vm()
            },
        );
        settle();
        let cancel = inside("Cancel")?;
        click(&app, &inside(button)?);
        // The wheel over the text, down to its end.
        let texts: Vec<_> = ElementHandle::find_by_accessible_label(&app, &text).collect();
        let [body] = texts.as_slice() else {
            return Err(format!("{title}: {} elements show the text", texts.len()));
        };
        for _ in 0..40 {
            app.window().dispatch_event(WindowEvent::PointerScrolled {
                position: LogicalPosition::new(width / 2.0, height / 2.0),
                delta_x: 0.0,
                delta_y: -400.0,
            });
            settle();
        }
        let end = body.absolute_position().y + body.size().height;
        if end > cancel.absolute_position().y {
            return Err(format!(
                "{title}: the end of the text stays at {end}, under the buttons at {}",
                cancel.absolute_position().y
            ));
        }
        inside("Cancel")?;
    }
    bridge::render_main(
        &app,
        &MainVm {
            move_sheet: Some(MoveSheetVm {
                text: format!("Move “{name}” to:"),
                targets: vec![MoveTarget {
                    vault: vault_id(2),
                    label: "Work".into(),
                }],
            }),
            ..folders_vm()
        },
    );
    settle();
    let picker = inside("Cancel").map(|_| ());
    app.hide().map_err(|e| e.to_string())?;
    picker.map_err(|e| format!("the move picker: {e}"))?;
    if *calls.borrow() != ["confirm", "confirm"] {
        return Err(format!("the confirm clicks gave {:?}", calls.borrow()));
    }
    Ok(
        " (860x520, a name of 256 lines: the buttons stay in the window and take a click; the \
        text scrolls to its end; the move picker keeps Cancel)"
            .into(),
    )
}

/// Final review F6: in the SAS confirm dialog, a device name and a vault name of 256 bytes each
/// stay inside the card, and they shrink together: neither sits at its 24 px minimum while the
/// other has more than its share (the widths differ by at most 8 px: the full stop shares the vault's box).
fn long_join_names_shrink_together() -> Result<String, String> {
    let (device, vault) = ("W".repeat(256), "M".repeat(256));
    let label = format!("{device} wants to join {vault}.");
    let app = sized_window(Page::Main, 1100.0, 700.0);
    bridge::render_join_confirm(
        &app,
        Some(&JoinConfirmVm {
            device: device.clone(),
            vault: vault.clone(),
            label: label.clone(),
            ..join_confirm_vm()
        }),
        None,
    );
    settle();
    let card = sheet_card(&app, &label)?;
    let (card_at, card_size) = (card.absolute_position(), card.size());
    let text = |name: &str| -> Result<(f32, f32), String> {
        let found: Vec<_> = ElementHandle::find_by_accessible_label(&app, name)
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Text))
            .collect();
        let [e] = found.as_slice() else {
            return Err(format!("{} texts show a name", found.len()));
        };
        let (at, size) = (e.absolute_position(), e.size());
        if at.x < card_at.x || at.x + size.width > card_at.x + card_size.width {
            return Err(format!("a name at {at:?}, {size:?} is outside the card"));
        }
        Ok((at.x, size.width))
    };
    let (_, device_width) = text(&device)?;
    let (_, vault_width) = text(&vault)?;
    if (device_width - vault_width).abs() > 8.0 || device_width.min(vault_width) <= 24.0 {
        return Err(format!(
            "the device name is {device_width} px wide, the vault name {vault_width} px"
        ));
    }
    Ok(format!(
        " (256-byte names: {device_width} and {vault_width} px, inside the card)"
    ))
}

/// The real controller with "Work" selected (one item) and a second vault "Home": the detail
/// shows "Move to vault…". Returns the controller, its runtime and the settled window.
fn move_fixture(dir: &Path) -> Result<(Arc<Mutex<Ctl>>, Rt, AppWindow), String> {
    let (mut c, rt, core) = real_controller(dir)?;
    let e = |e: p2pass_desktop::core_api::Error| e.to_string();
    let work = core.vault().create("Work").map_err(e)?;
    let home = core.vault().create("Home").map_err(e)?;
    let bank = bank_login();
    core.entry().save(work, &bank).map_err(e)?;
    let view = |id: VaultId, name: &str| VaultView {
        summary: VaultSummary {
            id,
            name: name.into(),
            entry_count: 1,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: Vec::new(),
        no_folder: 1,
        others: false,
    };
    c.ui.vaults = vec![view(home, "Home"), view(work, "Work")];
    c.ui.selected_vault = Some(work);
    c.ui.rows = vec![summary_of(work, &bank)];
    c.ui.selected_entry = Some(bank.entry_id);
    c.ui.detail = Some(EntryDetail::of(work, &bank));
    let ctl = Arc::new(Mutex::new(c));
    let app = shown_window(Page::Main);
    bridge::install_move_callbacks(&app, &ctl, &rt.handle());
    bridge::render(&app, &lock(&ctl));
    settle();

    Ok((ctl, rt, app))
}

/// R86 (amends R82): Escape or Cancel on the move picker closes it through the bridge's own
/// handlers (`bridge::install_move_callbacks`) and the real `cancel_move`, and the keyboard is
/// back on the detail's "Move to vault…" button, its opener: Space there opens the picker again.
fn move_picker_gives_the_focus_back() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (ctl, rt, app) = move_fixture(dir.path())?;

    let open = |app: &AppWindow| one_button(app, "Move to Home").is_ok();
    let closed = |app: &AppWindow| !open(app) && lock(&ctl).ui.move_sheet.is_none();
    let result = (|| {
        click(&app, &one_button(&app, "Move to vault…")?);
        if !open(&app) {
            return Err("the click on Move to vault… did not open the picker".to_owned());
        }
        press(&app, Key::Escape);
        if !closed(&app) {
            return Err("Escape did not close the picker".into());
        }
        key(&app, " ");
        settle();
        if !open(&app) {
            return Err("after Escape, Space did not reach the Move to vault… button".into());
        }
        click(&app, &one_button(&app, "Cancel")?);
        if !closed(&app) {
            return Err("Cancel did not close the picker".into());
        }
        key(&app, " ");
        settle();
        if !open(&app) {
            return Err("after Cancel, Space did not reach the Move to vault… button".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    drop(ctl);
    drop(rt);
    result?;
    Ok(
        " (Escape, then Cancel: the picker closes through cancel_move, and Space on the opener \
        opens it again)"
            .into(),
    )
}

// ---------------------------------------------------------- Task 9: invite, join, devices

/// A fixed invite code of the length a real one has (its QR code is version 15 or so).
fn fixed_code() -> String {
    const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let body: String = (0..560u32)
        .map(|i| char::from(BASE32[(i * 11 + i / 3) as usize % 32]))
        .collect();
    format!("P2PASS1:{body}")
}

static FIXED_CODE: OnceLock<String> = OnceLock::new();

/// The invite sheet of "Personal" with the fixed code, 9:41 before it expires.
fn invite_vm() -> InviteVm<'static> {
    InviteVm {
        serial: 1,
        vault: "Personal".into(),
        code: Some(FIXED_CODE.get_or_init(fixed_code).as_str()),
        countdown: "Expires in 9:41".into(),
        message: String::new(),
        counting: true,
    }
}

const JOIN_TEXT: &str = "Join request. Code: 123 456. Mac B wants to join Personal. Code: 123 \
                         456 — does the joining device show the same code? Allow?";

fn join_confirm_vm() -> JoinConfirmVm {
    JoinConfirmVm {
        request: JoinRequestId(7),
        device: "Mac B".into(),
        vault: "Personal".into(),
        code: "123 456".into(),
        label: JOIN_TEXT.into(),
        allow_ready: true,
        relay_line: String::new(),
    }
}

fn join_relay_consent_vm() -> JoinVm {
    JoinVm {
        status: "Only a relayed path to the other Mac is available. Continue through a relay? \
                 The data stays end-to-end encrypted; the relay sees the IP addresses and the \
                 time. This also turns on relayed sync for this vault on this Mac."
            .into(),
        relay_consent: true,
        ..join_waiting_vm_base()
    }
}

fn join_confirm_relayed_vm() -> JoinConfirmVm {
    JoinConfirmVm {
        relay_line: "This join goes through a relay (end-to-end encrypted). Allow also turns on \
                     relayed sync for this vault on this Mac."
            .into(),
        ..join_confirm_vm()
    }
}

fn join_waiting_vm_base() -> JoinVm {
    JoinVm {
        busy: false,
        code_line: String::new(),
        status: String::new(),
        ..join_waiting_vm()
    }
}

fn join_waiting_vm() -> JoinVm {
    JoinVm {
        code_line: "Code: 123 456 — check that the other Mac shows the same code".into(),
        status: "Waiting for the other Mac…".into(),
        error: false,
        busy: true,
        can_join: false,
        done: false,
        joined: String::new(),
        relay_consent: false,
        scanning: false,
        scan_text: String::new(),
        filled: 0,
    }
}

/// The "Sync details" sheet of "Personal": this Mac's fingerprint, the backup node, and a Mac
/// whose 512-byte name elides.
fn sync_details_vm() -> SyncDetailsVm {
    let mut long_name = String::new();
    while long_name.len() + "MacBook Pro of somebody ".len() <= 512 {
        long_name.push_str("MacBook Pro of somebody ");
    }
    let row = |name: &str, had_all: &str, has_all: &str| SyncDeviceRowVm {
        name: name.into(),
        had_all: format!("Last confirmed it had all records of this Mac: {had_all}"),
        has_all: format!("Last confirmed this Mac had all its records: {has_all}"),
    };
    SyncDetailsVm {
        vault_name: "Personal".into(),
        fingerprint: "5 records \u{b7} 3f9a1c07".into(),
        fingerprint_lead: "5 records \u{b7}".into(),
        fingerprint_hash: "3f9a1c07".into(),
        devices: vec![
            row("backup-node", "today 14:14", "today 14:12"),
            row(&long_name, "yesterday 09:02", "12 Nov 09:02"),
        ],
        no_devices: false,
    }
}

/// The sections of the Settings sheet as the controller lists them (`SettingsSection::ALL`), and
/// the index of `shown` among them: the fixtures cannot list other sections than the app.
fn settings_sections(shown: SettingsSection) -> (Vec<String>, usize) {
    let labels = SettingsSection::ALL
        .iter()
        .map(|s| s.label().to_owned())
        .collect();
    let index = SettingsSection::ALL
        .iter()
        .position(|s| *s == shown)
        .unwrap_or(0);
    (labels, index)
}

/// "Personal" with this Mac, a named Mac and one with no name (its id's first 8 hex
/// characters); "Work" with this Mac alone.
fn settings_vm() -> SettingsVm {
    let row = |text: &str, detail: &str, heading: bool| DeviceRowVm {
        text: text.into(),
        detail: detail.into(),
        heading,
    };
    let (sections, section) = settings_sections(SettingsSection::Devices);
    SettingsVm {
        sections,
        section,
        shown: SettingsSection::Devices,
        rows: vec![
            row("Personal", "", true),
            row("Mac A", "This Mac", false),
            row("Mac B", "", false),
            row("3f2a9c1e", "", false),
            row("Work", "", true),
            row("Mac A", "This Mac", false),
        ],
        message: String::new(),
        general: GeneralVm::default(),
        apps: ConnectedAppsVm::default(),
    }
}

/// R50 (R36 extended) for Task 9: the invite sheet (its code and QR code), the join sheet (a
/// typed code in its field), Settings → Devices (member names) and, sync details design §5, the
/// "Sync details" sheet (a member name) live in globals that outlive the page. After a lock, `render` leaves their strings blank, the QR image empty, every model
/// empty and the field gone, and no element of the window exposes the code or a name. The no-ack
/// message waits (R95), but not on the lock screen.
fn pairing_sheets_clear_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, _core) = real_controller(dir.path())?;
    let vault = vault_id(1);
    let code = fixed_code();
    c.ui.invite = Some(InviteSheet {
        vault,
        serial: 3,
        state: Invite::Ready {
            code: Zeroizing::new(code.clone()),
            expires_at: u64::MAX,
        },
    });
    c.ui.settings = Some(SettingsSheet {
        section: SettingsSection::Devices,
        devices: Some(vec![VaultMembers {
            vault,
            name: "Work".into(),
            members: vec![MemberInfo {
                peer: PeerId([0x3f; 32]),
                name: Some("Mac Zed".into()),
                is_self: false,
            }],
        }]),
        error: None,
        read: 0,
        general: GeneralState::default(),
        apps: Default::default(),
    });
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let (invite, settings) = (app.global::<InviteState>(), app.global::<SettingsState>());
    if invite.get_code() != code.as_str() || invite.get_qr().size().width == 0 {
        return Err("the invite sheet does not show its code and QR code".into());
    }
    if settings.get_rows().row_count() != 2 {
        return Err("Settings → Devices does not list the member".into());
    }
    // The join sheet over it, typed into (its own render, as each edit does).
    c.ui.invite = None;
    c.ui.settings = None;
    c.open_join();
    bridge::render(&app, &c);
    settle();
    click(&app, &one_field(&app, "Invite code")?);
    type_text(&app, "P2PASS1:TYPEDSECRET");
    c.set_join_code(Zeroizing::new("P2PASS1:TYPEDSECRET".into()));
    if one_field(&app, "Invite code")?
        .accessible_value()
        .as_deref()
        != Some("P2PASS1:TYPEDSECRET")
    {
        return Err("the join field does not hold the typed code".into());
    }
    // Every sheet at once, then the lock. Sync details design §5: the "Sync details" sheet
    // names a device.
    c.ui.invite = Some(InviteSheet {
        vault,
        serial: 4,
        state: Invite::Ready {
            code: Zeroizing::new(code.clone()),
            expires_at: u64::MAX,
        },
    });
    c.ui.sync_details = Some(SyncDetailsSheet {
        vault,
        read: 1,
        shown: SyncShown::Ready(SyncDetailsRead {
            fingerprint: "5 records \u{b7} 3f9a1c07".into(),
            lead: "5 records \u{b7}".into(),
            hash: "3f9a1c07".into(),
            devices: vec![SyncDeviceRowVm {
                name: "Mac Eta".into(),
                had_all: "Last confirmed it had all records of this Mac: today 14:14".into(),
                has_all: "Last confirmed this Mac had all its records: today 14:14".into(),
            }],
        }),
    });
    let followups = c.handle_event(CoreEvent::JoinAdmittedNoAck {
        device_name: "Mac Yod".into(),
        vault_name: "Work".into(),
    });
    drop(followups);
    bridge::render(&app, &c);
    settle();
    if !app.global::<JoinConfirmState>().get_notice_open() {
        return Err("the no-ack message does not show".into());
    }
    let details = app.global::<SyncDetailsState>();
    if !details.get_open() || details.get_devices().row_count() != 1 {
        return Err("the Sync details sheet does not list the device".into());
    }
    // A join request in front of it (R106 m6: the dialog shows before the lock).
    let followups = c.handle_event(CoreEvent::JoinConfirm {
        request: JoinRequestId(9),
        device_name: "Mac Xi".into(),
        vault_name: "Work".into(),
        sas: Sas(654_321),
        relayed: false,
        vault: VaultId([7; 32]),
        peer: PeerId([8; 32]),
    });
    drop(followups);
    bridge::render(&app, &c);
    settle();
    if !app.global::<JoinConfirmState>().get_open() || exposing(&app, &["Mac Xi"]) == 0 {
        return Err("the join request does not show".into());
    }

    c.lock();
    bridge::render(&app, &c);
    settle();
    let (join, confirm) = (app.global::<JoinState>(), app.global::<JoinConfirmState>());
    let mut left: Vec<String> = [
        ("invite code", invite.get_code()),
        ("invite vault", invite.get_vault()),
        ("countdown", invite.get_countdown()),
        ("invite message", invite.get_message()),
        ("join code line", join.get_code_line()),
        ("join status", join.get_status()),
        ("request device", confirm.get_device()),
        ("request code", confirm.get_code()),
        ("request label", confirm.get_label()),
        ("no-ack device", confirm.get_notice_device()),
        ("no-ack label", confirm.get_notice_label()),
        ("settings message", settings.get_message()),
        ("sync details vault", details.get_vault_name()),
        ("sync details fingerprint", details.get_fingerprint()),
        (
            "sync details fingerprint lead",
            details.get_fingerprint_lead(),
        ),
        (
            "sync details fingerprint hash",
            details.get_fingerprint_hash(),
        ),
    ]
    .into_iter()
    .filter(|(_, text)| !text.is_empty())
    .map(|(what, text)| format!("{what} {text:?}"))
    .collect();
    for (what, on) in [
        ("an open invite sheet", invite.get_open()),
        ("a running countdown", invite.get_counting()),
        ("an open join sheet", join.get_open()),
        ("an open join request", confirm.get_open()),
        ("an open no-ack message", confirm.get_notice_open()),
        ("an open Settings sheet", settings.get_open()),
        ("an open Sync details sheet", details.get_open()),
        ("a Sync details empty line", details.get_no_devices()),
    ] {
        if on {
            left.push(what.into());
        }
    }
    let qr = invite.get_qr().size();
    if qr.width > 0 || invite.get_qr_serial() != 0 {
        left.push(format!("a QR image of {}x{}", qr.width, qr.height));
    }
    let rows = settings.get_rows().row_count();
    if rows > 0 {
        left.push(format!("{rows} device rows"));
    }
    let rows = details.get_devices().row_count();
    if rows > 0 {
        left.push(format!("{rows} Sync details rows"));
    }
    let exposed = exposing(
        &app,
        &[
            "P2PASS1",
            "TYPEDSECRET",
            "Mac Zed",
            "Mac Yod",
            "Mac Xi",
            "Mac Eta",
            "654 321",
        ],
    );
    if exposed > 0 {
        left.push(format!("{exposed} elements that expose the code or a name"));
    }
    let waits = c.ui.notices.len();
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    if !left.is_empty() {
        return Err(format!(
            "after the lock the window still holds: {}",
            left.join(", ")
        ));
    }
    if waits != 1 {
        return Err(format!("R95: {waits} no-ack messages wait after the lock"));
    }
    Ok(
        " (invite code and QR, a typed join field, member names, a join request and a no-ack \
        message; then a lock: all empty, the message waits in the controller)"
            .into(),
    )
}

/// R97 (R26 shape): the "Invite code" field of the join sheet holds a secret: ⌘V pastes into it
/// and typing works, but ⌘C and ⌘X put nothing on the clipboard (the headless platform's slot,
/// never the system clipboard) and leave the text as it is.
fn join_field_refuses_copy() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &two_vaults_vm());
    bridge::render_join(
        &app,
        Some(&JoinVm {
            code_line: String::new(),
            status: String::new(),
            error: false,
            busy: false,
            can_join: true,
            done: false,
            joined: String::new(),
            relay_consent: false,
            scanning: false,
            scan_text: String::new(),
            filled: 0,
        }),
    );
    settle();
    let result = (|| {
        let field = one_field(&app, "Invite code")?;
        click(&app, &field);
        type_text(&app, "P2PASS1:SECRET");
        *clipboard_slot() = Some("-pasted".into());
        command(&app, "v");
        for key in ["c", "x"] {
            *clipboard_slot() = None;
            command(&app, "a");
            command(&app, key);
            if let Some(copied) = clipboard_slot().take() {
                return Err(format!("⌘{key} put {copied:?} on the clipboard"));
            }
        }
        let text = field.accessible_value().unwrap_or_default();
        if text != "P2PASS1:SECRET-pasted" {
            return Err(format!(
                "the field holds {text:?}: ⌘V did not paste (then the refusal proves nothing), \
                 or ⌘X cut text"
            ));
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    Ok(" (⌘V pastes; ⌘C and ⌘X copy nothing, the text stays)".into())
}

/// R102: the joined vault's name (from another device, 512 bytes here) shows after the fixed
/// word "Joined" in one eliding line.
fn joined_name_elides() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let name = "é".repeat(256);
    bridge::render_main(&app, &two_vaults_vm());
    bridge::render_join(
        &app,
        Some(&JoinVm {
            code_line: String::new(),
            status: String::new(),
            error: false,
            busy: false,
            can_join: false,
            done: true,
            joined: name.clone(),
            relay_consent: false,
            scanning: false,
            scan_text: String::new(),
            filled: 0,
        }),
    );
    settle();
    let found: Vec<_> = ElementHandle::find_by_accessible_label(&app, &name).collect();
    let words = ElementHandle::find_by_accessible_label(&app, "Joined").count();
    let result = match found.as_slice() {
        [shown] if shown.size().height <= 24.0 && words == 1 => Ok(format!(
            " (\"Joined\" and a 512-byte name in one line of {} px)",
            shown.size().height
        )),
        [shown] => Err(format!(
            "the name is {} px high, {words} \"Joined\" texts",
            shown.size().height
        )),
        _ => Err(format!("{} elements show the name", found.len())),
    };
    app.hide().map_err(|e| e.to_string())?;
    result
}

/// R101: the keyboard follows the topmost dialog. Two join requests over an open invite sheet of
/// their vault, through the bridge's own handlers on a real controller: Escape declines the first,
/// which closes the invite sheet under it (R88) and shows the second; Escape at once declines the
/// second too (the dialog has the keyboard after each step).
fn join_requests_keep_the_keyboard() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (mut c, rt, core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let work = core.vault().create("Work").map_err(|e| e.to_string())?;
    c.ui.vaults = vec![VaultView {
        summary: VaultSummary {
            id: work,
            name: "Work".into(),
            entry_count: 0,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: Vec::new(),
        no_folder: 0,
        others: false,
    }];
    c.ui.invite = Some(InviteSheet {
        vault: work,
        serial: 3,
        state: Invite::Ready {
            code: Zeroizing::new(fixed_code()),
            expires_at: u64::MAX,
        },
    });
    for (n, device) in [(1, "Mac B"), (2, "Mac C")] {
        let followups = c.handle_event(CoreEvent::JoinConfirm {
            request: JoinRequestId(n),
            device_name: device.into(),
            vault_name: "Work".into(),
            sas: Sas(123_456),
            relayed: false,
            vault: VaultId([7; 32]),
            peer: PeerId([8; 32]),
        });
        drop(followups);
    }
    let ctl = Arc::new(Mutex::new(c));
    let app = shown_window(Page::Main);
    bridge::install_join_confirm_callbacks(&app, &ctl, &rt.handle());
    bridge::render(&app, &lock(&ctl));
    settle();
    let shown = |ctl: &Mutex<Ctl>| {
        lock(ctl)
            .join_confirm_vm()
            .map(|vm| vm.device)
            .unwrap_or_default()
    };
    let result = (|| {
        if shown(&ctl) != "Mac B" || !app.global::<InviteState>().get_open() {
            return Err("the first request does not show over the invite sheet".to_owned());
        }
        press(&app, Key::Escape);
        if shown(&ctl) != "Mac C" || app.global::<InviteState>().get_open() {
            return Err(format!(
                "after the first Escape: {:?} shows, invite sheet open {}",
                shown(&ctl),
                app.global::<InviteState>().get_open()
            ));
        }
        press(&app, Key::Escape);
        if !lock(&ctl).ui.modals.is_empty() {
            return Err(format!(
                "the second Escape did not reach the dialog: {:?} still shows",
                shown(&ctl)
            ));
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    drop(ctl);
    drop(rt);
    result?;
    Ok(" (two requests over the invite sheet: Escape, Escape declines both)".into())
}

/// R113 (amends R101): while a join request shows, no opener takes the keyboard back, through the
/// bridge's own handlers on a real controller and real keys. A request comes while the move
/// picker is open; the picker closes through its accessible Cancel (and, the second time,
/// through the controller, as a close with no click would): Escape declines the request, so the
/// detail's "Move to vault…" button did not take the keyboard. Third, a request comes while a
/// vault row's "…" menu is open; a click beside the menu, on the dialog: Escape declines it, so the
/// menu's opener did not take the keyboard when the menu closed.
fn openers_yield_to_a_join_request() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (mut c, rt, core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let e = |e: p2pass_desktop::core_api::Error| e.to_string();
    let work = core.vault().create("Work").map_err(e)?;
    let home = core.vault().create("Home").map_err(e)?;
    let bank = bank_login();
    core.entry().save(work, &bank).map_err(e)?;
    let view = |id: VaultId, name: &str| VaultView {
        summary: VaultSummary {
            id,
            name: name.into(),
            entry_count: 1,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: Vec::new(),
        no_folder: 1,
        others: false,
    };
    c.ui.vaults = vec![view(home, "Home"), view(work, "Work")];
    c.ui.selected_vault = Some(work);
    c.ui.rows = vec![summary_of(work, &bank)];
    c.ui.selected_entry = Some(bank.entry_id);
    c.ui.detail = Some(EntryDetail::of(work, &bank));
    let ctl = Arc::new(Mutex::new(c));
    let app = shown_window(Page::Main);
    bridge::install_move_callbacks(&app, &ctl, &rt.handle());
    bridge::install_join_confirm_callbacks(&app, &ctl, &rt.handle());
    bridge::render(&app, &lock(&ctl));
    settle();

    let request = |n: u64| {
        let followups = lock(&ctl).handle_event(CoreEvent::JoinConfirm {
            request: JoinRequestId(n),
            device_name: format!("Mac {n}"),
            vault_name: "Home".into(),
            sas: Sas(123_456),
            relayed: false,
            vault: VaultId([7; 32]),
            peer: PeerId([8; 32]),
        });
        drop(followups);
        bridge::render(&app, &lock(&ctl));
        settle();
    };
    let shows = |n: u64| {
        lock(&ctl).ui.modals.iter().any(
            |m| matches!(m, Modal::JoinConfirm { request, .. } if *request == JoinRequestId(n)),
        )
    };
    let result = (|| {
        // 1. The picker's Cancel, as an accessible action.
        click(&app, &one_button(&app, "Move to vault…")?);
        request(1);
        one_button(&app, "Cancel")?.invoke_accessible_default_action();
        settle();
        if lock(&ctl).ui.move_sheet.is_some() {
            return Err("Cancel did not close the picker".into());
        }
        press(&app, Key::Escape);
        if shows(1) {
            return Err("after the picker's Cancel, Escape did not reach the request".into());
        }
        // 2. The controller closes the picker.
        click(&app, &one_button(&app, "Move to vault…")?);
        request(2);
        lock(&ctl).cancel_move();
        bridge::render(&app, &lock(&ctl));
        settle();
        press(&app, Key::Escape);
        if shows(2) {
            return Err(
                "after the controller closed the picker, Escape did not reach the request".into(),
            );
        }
        // 3. A popup menu open when the request comes; a click on the dialog, beside the menu.
        click(&app, &one_button(&app, "Actions for Home")?);
        if one_button(&app, "New folder…").is_err() {
            return Err("the vault menu did not open".into());
        }
        request(3);
        let dialog: Vec<_> = ElementHandle::find_by_accessible_label(
            &app,
            &lock(&ctl)
                .join_confirm_vm()
                .map(|vm| vm.label)
                .unwrap_or_default(),
        )
        .collect();
        let [dialog] = dialog.as_slice() else {
            return Err(format!("{} dialogs show the request", dialog.len()));
        };
        click(&app, dialog);
        press(&app, Key::Escape);
        if shows(3) {
            return Err("after the menu closed, Escape did not reach the request".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    drop(ctl);
    drop(rt);
    result?;
    Ok(
        " (a request over the move picker: its Cancel, then a close by the controller; over an open \
        vault menu: a click on the dialog; Escape declines each time)"
            .into(),
    )
}

/// The controls of Task 9 call their callbacks with the right argument: the "+" menu (New vault…,
/// Join a vault…), the vault menu (Invite a device…, Sync details…, Leave vault…; each refused
/// while the vault leaves, by the accessible action, Return, Space and a click, R106), the gear button, the invite sheet (Copy, ⌘C on the code, its 1 s tick, Close,
/// Escape), the join sheet (each edit, Join with the field's text, Cancel), the join request
/// (its accessible label is the whole sentence; Allow, Decline and Escape answer its request) and
/// the no-ack message (OK).
fn pairing_actions_reach_their_callbacks() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let log = |prefix: &'static str| {
        let calls = Rc::clone(&calls);
        move |arg: SharedString| calls.borrow_mut().push(format!("{prefix} {arg}"))
    };
    let mark = |what: &'static str| {
        let calls = Rc::clone(&calls);
        move || calls.borrow_mut().push(what.to_owned())
    };
    let main = app.global::<MainState>();
    main.on_open_create_vault(mark("new-vault"));
    main.on_new_folder(log("new-folder"));
    main.on_open_join(mark("open-join"));
    main.on_invite_device(log("invite"));
    main.on_sync_details(log("sync-details"));
    main.on_leave_vault(log("leave"));
    main.on_open_settings(mark("settings"));
    let invite = app.global::<InviteState>();
    invite.on_copy(mark("copy"));
    invite.on_close(mark("close-invite"));
    invite.on_tick(mark("tick"));
    let join = app.global::<JoinState>();
    join.on_code_edited(log("edit"));
    join.on_join(log("join"));
    join.on_cancel(mark("cancel-join"));
    join.on_continue_relayed(mark("continue-relayed"));
    join.on_cancel_relay(mark("cancel-relay"));
    join.on_scan(mark("scan"));
    join.on_paste(mark("paste"));
    let confirm = app.global::<JoinConfirmState>();
    confirm.on_allow(log("allow"));
    confirm.on_decline(log("decline"));
    confirm.on_dismiss_notice(mark("dismiss-notice"));

    let result = (|| {
        let personal = RowKey::Vault(vault_id(1));
        bridge::render_main(&app, &folders_vm());
        settle();
        for item in ["New vault…", "Join a vault…"] {
            one_button(&app, "Add a vault")?.invoke_accessible_default_action();
            settle();
            one_button(&app, item)?.invoke_accessible_default_action();
            settle();
        }
        for item in ["Invite a device…", "Sync details…", "Leave vault…"] {
            one_button(&app, "Actions for Personal")?.invoke_accessible_default_action();
            settle();
            one_button(&app, item)?.invoke_accessible_default_action();
            settle();
        }
        one_button(&app, "Settings")?.invoke_accessible_default_action();
        // While "Personal" leaves, its Invite, Sync details and Leave are disabled.
        let mut leaving = folders_vm();
        if let Some(row) = leaving.sidebar.iter_mut().find(|r| r.key == personal) {
            row.leaving = true;
        }
        bridge::render_main(&app, &leaving);
        settle();
        one_button(&app, "Actions for Personal")?.invoke_accessible_default_action();
        settle();
        for item in ["Invite a device…", "Sync details…", "Leave vault…"] {
            one_button(&app, item)?.invoke_accessible_default_action();
            settle();
        }
        // R106 (m6): the keyboard and a click are refused too.
        press(&app, Key::DownArrow);
        press(&app, Key::Return);
        press(&app, Key::DownArrow);
        key(&app, " ");
        settle();
        // The menu is a popup under the row: its elements give positions inside it.
        let row = one_button(&app, "Personal")?;
        let (at, size) = (row.absolute_position(), row.size());
        let menu = LogicalPosition::new(at.x + size.width - 170.0, at.y + size.height);
        click_in(&app, menu, &one_button(&app, "Invite a device…")?);
        if one_button(&app, "Invite a device…").is_err() {
            return Err("a click on a disabled choice closed the menu".into());
        }
        // The same paths work on the enabled choice: Return, then a click.
        press(&app, Key::UpArrow);
        press(&app, Key::UpArrow);
        press(&app, Key::Return);
        one_button(&app, "Actions for Personal")?.invoke_accessible_default_action();
        settle();
        click_in(&app, menu, &one_button(&app, "New folder…")?);
        if one_button(&app, "New folder…").is_ok() {
            return Err("a click on an enabled choice did not choose it".into());
        }

        // The invite sheet: Copy, ⌘C in the code, the tick (the clock moves 60 s per settle),
        // Close, Escape.
        bridge::render_main(&app, &folders_vm());
        bridge::render_invite(&app, Some(&invite_vm()));
        settle();
        one_button(&app, "Copy invite code")?.invoke_accessible_default_action();
        // Task 12: the code box scrolls, so the field is taller than the box and its middle is
        // outside the box: click its first line (the helper clicks the middle of an element).
        let field = one_field(&app, "Invite code")?;
        let at = field.absolute_position();
        let position = LogicalPosition::new(at.x + 12.0, at.y + 8.0);
        let button = PointerEventButton::Left;
        app.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        app.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        app.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
        settle();
        command(&app, "c");
        one_button(&app, "Close")?.invoke_accessible_default_action();
        // From the code field (it has the keyboard): Escape reaches the sheet.
        press(&app, Key::Escape);
        bridge::render_invite(&app, None);
        settle();

        // The join sheet: typing, Join, Cancel.
        bridge::render_join(
            &app,
            Some(&JoinVm {
                code_line: String::new(),
                status: String::new(),
                error: false,
                busy: false,
                can_join: true,
                done: false,
                joined: String::new(),
                relay_consent: false,
                scanning: false,
                scan_text: String::new(),
                filled: 0,
            }),
        );
        settle();
        click(&app, &one_field(&app, "Invite code")?);
        type_text(&app, "P2");
        one_button(&app, "Join")?.invoke_accessible_default_action();
        // Task 10: the switch, by a click, by the keyboard (it has the focus after the click) and
        // by its accessible action.
        click(&app, &one_button(&app, "Scan QR code")?);
        key(&app, " ");
        // R118 (M1): while a join runs the switch is disabled: its Space and Return do nothing.
        bridge::render_join(
            &app,
            Some(&JoinVm {
                busy: true,
                can_join: false,
                ..join_scan_vm(false, "")
            }),
        );
        settle();
        key(&app, " ");
        press(&app, Key::Return);
        bridge::render_join(
            &app,
            Some(&JoinVm {
                can_join: true,
                ..join_scan_vm(false, "")
            }),
        );
        settle();
        one_button(&app, "Paste code")?.invoke_accessible_default_action();
        one_button(&app, "Cancel")?.invoke_accessible_default_action();
        bridge::render_join(&app, None);
        settle();

        // The relay consent view: Continue is the default button (Return, once, with no click
        // before), the Cancel button goes back to the field, Escape closes the sheet. The sheet
        // had the field, which had the keyboard; the consent view takes it.
        bridge::render_join(&app, Some(&join_scan_vm(false, "")));
        settle();
        click(&app, &one_field(&app, "Invite code")?);
        bridge::render_join(&app, Some(&join_relay_consent_vm()));
        settle();
        press(&app, Key::Return);
        one_button(&app, "Cancel")?.invoke_accessible_default_action();
        press(&app, Key::Escape);
        bridge::render_join(&app, None);
        settle();

        // The join request: its label, Allow, Decline, Escape; then the no-ack message.
        // R98: Allow refused while the request is new on screen.
        bridge::render_join_confirm(
            &app,
            Some(&JoinConfirmVm {
                allow_ready: false,
                ..join_confirm_vm()
            }),
            None,
        );
        settle();
        one_button(&app, "Allow")?.invoke_accessible_default_action();
        bridge::render_join_confirm(&app, Some(&join_confirm_vm()), None);
        settle();
        let dialogs: Vec<_> = ElementHandle::find_by_accessible_label(&app, JOIN_TEXT)
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Groupbox))
            .collect();
        if dialogs.len() != 1 {
            return Err(format!(
                "{} dialogs are labelled with the sentence",
                dialogs.len()
            ));
        }
        one_button(&app, "Allow")?.invoke_accessible_default_action();
        one_button(&app, "Decline")?.invoke_accessible_default_action();
        press(&app, Key::Escape);
        bridge::render_join_confirm(
            &app,
            None,
            Some(&NoticeVm {
                device: "Mac B".into(),
                vault: "Personal".into(),
                label: "Mac B was added to Personal but may not have received the key. If it \
                        doesn't appear in sync, create a new invite."
                    .into(),
            }),
        );
        settle();
        one_button(&app, "OK")?.invoke_accessible_default_action();
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;

    let personal = RowKey::Vault(vault_id(1)).token();
    let calls = calls.borrow();
    let ticks = calls.iter().filter(|c| *c == "tick").count();
    let rest: Vec<&String> = calls.iter().filter(|c| *c != "tick").collect();
    let expected = [
        "new-vault".to_owned(),
        "open-join".into(),
        format!("invite {personal}"),
        format!("sync-details {personal}"),
        format!("leave {personal}"),
        "settings".into(),
        format!("new-folder {personal}"),
        format!("new-folder {personal}"),
        "copy".into(),
        "copy".into(),
        "close-invite".into(),
        "close-invite".into(),
        "edit P".into(),
        "edit P2".into(),
        "join P2".into(),
        "scan".into(),
        "scan".into(),
        "paste".into(),
        "cancel-join".into(),
        "continue-relayed".into(),
        "cancel-relay".into(),
        "cancel-join".into(),
        "allow 7".into(),
        "decline 7".into(),
        "decline 7".into(),
        "dismiss-notice".into(),
    ];
    if rest != expected.iter().collect::<Vec<_>>() {
        return Err(format!("calls {rest:?}, expected {expected:?}"));
    }
    if ticks == 0 {
        return Err("the countdown never ticked".into());
    }
    Ok(format!(
        " (add menu, vault menu, disabled while leaving (action, Return, Space, click; an enabled \
        choice by Return and by click), Settings, invite Copy/⌘C/tick ×{ticks}/\
        Close/Escape, join edits/Join/Scan QR code (click, Space; no keys while disabled)/Paste \
        code/Cancel, the request's sentence label, Allow/Decline/Escape, the no-ack OK)"
    ))
}

// ------------------------------------------------------------------- Task 10: "Scan QR"

const CAMERA_RUNNING: &str = "Hold the invite QR code in front of the camera.";
const CAMERA_OFF: &str = "Camera access is off. Allow it in System Settings → Privacy & Security \
                          → Camera, or paste the code.";

/// The join sheet with the camera (`scanning`) or the field, and `scan_text` under it.
fn join_scan_vm(scanning: bool, scan_text: &str) -> JoinVm {
    JoinVm {
        code_line: String::new(),
        status: String::new(),
        error: false,
        busy: false,
        can_join: false,
        done: false,
        joined: String::new(),
        relay_consent: false,
        scanning,
        scan_text: scan_text.into(),
        filled: 0,
    }
}

/// A fixed camera frame, 640 × 360 as the scanner makes them: a grey room (shades from left to
/// right), and the fixed invite's QR code (3 frame pixels a module) on white paper, mirrored as
/// the preview shows it.
fn preview_frame() -> SharedPixelBuffer<Rgb8Pixel> {
    let qr = p2pass_desktop::qr::pixels(FIXED_CODE.get_or_init(fixed_code)).expect("a QR code");
    let side = qr.width() as usize;
    let qr_px = qr.as_slice();
    // 8 px modules to 3 px: a QR image pixel every 8/3 frame pixels.
    let shown = side * 3 / 8;
    let (left, top) = ((640 - shown) / 2, (360 - shown) / 2);
    let mut frame = SharedPixelBuffer::<Rgb8Pixel>::new(640, 360);
    for (i, px) in frame.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = (639 - i % 640, i / 640);
        let grey = (70 + x / 8) as u8;
        *px = Rgb8Pixel {
            r: grey,
            g: grey.saturating_sub(6),
            b: grey.saturating_sub(12),
        };
        if (left..left + shown).contains(&x) && (top..top + shown).contains(&y) {
            let (u, v) = ((x - left) * 8 / 3, (y - top) * 8 / 3);
            let light = qr_px[v * side + u].r;
            let tone = if light > 128 { 232 } else { 34 };
            *px = Rgb8Pixel {
                r: tone,
                g: tone,
                b: tone,
            };
        }
    }
    frame
}

/// R117: the camera preview of `shot` shows the fixed frame's QR code: inside the "Camera
/// preview" image, at least 1,000 pixels of its dark modules (every channel under 60) and 1,000
/// of its light ones (every channel over 200); the frame's grey room is neither.
fn preview_shows_the_qr_code(
    app: &AppWindow,
    shot: &SharedPixelBuffer<Rgba8Pixel>,
) -> Result<(), String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, "Camera preview").collect();
    let [preview] = found.as_slice() else {
        return Err(format!("{} camera previews", found.len()));
    };
    let (at, size) = (preview.absolute_position(), preview.size());
    let px = |v: f32| (v * SCALE) as usize;
    let width = shot.width() as usize;
    let (x0, y0) = (px(at.x), px(at.y));
    let (x1, y1) = (
        px(at.x + size.width).min(width),
        px(at.y + size.height).min(shot.height() as usize),
    );
    let pixels = shot.as_slice();
    let (mut dark, mut light) = (0, 0);
    for y in y0..y1 {
        for p in &pixels[y * width + x0..y * width + x1] {
            if p.r < 60 && p.g < 60 && p.b < 60 {
                dark += 1;
            } else if p.r > 200 && p.g > 200 && p.b > 200 {
                light += 1;
            }
        }
    }
    if dark < 1_000 || light < 1_000 {
        return Err(format!(
            "the camera preview ({x0},{y0})–({x1},{y1}) shows no QR code: {dark} dark and \
             {light} light module pixels"
        ));
    }
    Ok(())
}

type OnCode = Box<dyn FnOnce(Zeroizing<String>) + Send>;
/// The answer of a macOS camera prompt.
type OnAnswer = Box<dyn FnOnce(bool) + Send>;

/// R107: the harness camera; it never opens a real camera. `start` keeps the scan's `on_code`
/// (a case sends a code with it), each handle counts its stop, and `request_access` keeps the
/// prompt's answer for the case.
#[derive(Default)]
struct FakeCamera {
    /// `None`: authorized.
    access: Mutex<Option<CameraAccess>>,
    starts: Mutex<Vec<(u64, Option<OnCode>)>>,
    asks: Mutex<Vec<OnAnswer>>,
    stops: Arc<AtomicUsize>,
}

impl FakeCamera {
    fn send_code(&self, scan: u64, code: &str) -> Result<(), String> {
        let on_code = self
            .starts
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(n, _)| *n == scan)
            .and_then(|(_, on_code)| on_code.take())
            .ok_or_else(|| format!("scan {scan} did not start, or sent its code already"))?;
        on_code(Zeroizing::new(code.into()));
        Ok(())
    }

    fn answer(&self, granted: bool) -> Result<(), String> {
        let done = self
            .asks
            .lock()
            .unwrap()
            .pop()
            .ok_or("no camera prompt is open")?;
        done(granted);
        Ok(())
    }

    fn stops(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }
}

impl ScanCamera for FakeCamera {
    fn access(&self) -> CameraAccess {
        self.access
            .lock()
            .unwrap()
            .unwrap_or(CameraAccess::Authorized)
    }

    fn request_access(&self, done: Box<dyn FnOnce(bool) + Send>) {
        self.asks.lock().unwrap().push(done);
    }

    fn start(
        &self,
        scan: u64,
        on_code: OnCode,
        _on_end: Box<dyn FnOnce() + Send>,
    ) -> Result<ScanHandle, StartError> {
        self.starts.lock().unwrap().push((scan, Some(on_code)));
        let stops = Arc::clone(&self.stops);
        Ok(ScanHandle::new(move || {
            stops.fetch_add(1, Ordering::SeqCst);
        }))
    }
}

/// The number of the scan of the join sheet of `c` (0: none).
fn scan_serial(c: &Ctl) -> u64 {
    c.ui.join.as_ref().map_or(0, |s| s.scan_serial)
}

fn scan_running(c: &Ctl) -> bool {
    c.ui.join
        .as_ref()
        .is_some_and(|s| matches!(s.scan, ScanState::Running(_)))
}

/// The join of the sheet of `c` ended with a text (the scanned codes of these cases are not
/// invites that core can read).
fn join_failed(c: &Ctl) -> bool {
    c.join_vm().is_some_and(|vm| vm.error)
}

/// R50, R109 for Task 10: the camera's preview (it can show the invite QR code) and the scanned
/// code (in the field and in `JoinState`'s copy) live in the window. A real controller with the
/// harness camera: a first scan's code fills the field (R97) and its join fails; a second scan
/// shows a frame. After a lock, `render` leaves the preview empty, the copy blank and the field
/// gone; a late frame of the scan does not show; both cameras stopped.
fn scan_preview_clears_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, _core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let camera = Arc::new(FakeCamera::default());
    let ctl = Arc::new(Mutex::new(c));
    lock(&ctl).set_camera(Arc::clone(&camera) as Arc<dyn ScanCamera>);
    let app = shown_window(Page::Main);
    let result = (|| -> Result<(), String> {
        lock(&ctl).open_join();
        // The sheet's elements are built only when the window is read (here: at the field's
        // check, after the fill): the field takes the code in its `init`.
        bridge::render(&app, &lock(&ctl));
        settle();
        AppController::scan_join(&ctl, &rt.handle());
        let first = scan_serial(&lock(&ctl));
        if !run_until(&jobs, &ctl, scan_running) {
            return Err("the first scan's camera does not run".into());
        }
        camera.send_code(first, "P2PASS1:SCANNEDSECRET")?;
        if !run_until(&jobs, &ctl, join_failed) {
            return Err("the scanned code's join does not end".into());
        }
        bridge::render(&app, &lock(&ctl));
        settle();
        let field = one_field(&app, "Invite code")?;
        if field.accessible_value().as_deref() != Some("P2PASS1:SCANNEDSECRET") {
            return Err(format!(
                "R97: the field holds {:?}, not the scanned code",
                field.accessible_value()
            ));
        }
        AppController::scan_join(&ctl, &rt.handle());
        let second = scan_serial(&lock(&ctl));
        if !run_until(&jobs, &ctl, scan_running) {
            return Err("the second scan's camera does not run".into());
        }
        bridge::render(&app, &lock(&ctl));
        bridge::show_frame(&app, &lock(&ctl), second, preview_frame());
        settle();
        let join = app.global::<JoinState>();
        if join.get_preview().size().width != 640 || !join.get_scanning() {
            return Err("the second scan's frame does not show".into());
        }

        lock(&ctl).lock();
        bridge::render(&app, &lock(&ctl));
        bridge::show_frame(&app, &lock(&ctl), second, preview_frame());
        settle();
        let mut left: Vec<String> = [
            ("scan text", join.get_scan_text()),
            ("field copy", join.get_fill_text()),
        ]
        .into_iter()
        .filter(|(_, text)| !text.is_empty())
        .map(|(what, text)| format!("{what} {text:?}"))
        .collect();
        let preview = join.get_preview().size();
        if preview.width > 0 {
            left.push(format!("a preview of {}x{}", preview.width, preview.height));
        }
        for (what, on) in [
            ("an open join sheet", join.get_open()),
            ("the camera view", join.get_scanning()),
            ("a field copy number", join.get_fill_serial() != 0),
        ] {
            if on {
                left.push(what.into());
            }
        }
        let exposed = exposing(&app, &["SCANNEDSECRET"]);
        if exposed > 0 {
            left.push(format!("{exposed} elements that expose the code"));
        }
        if !left.is_empty() {
            return Err(format!(
                "after the lock the window still holds: {}",
                left.join(", ")
            ));
        }
        match camera.stops() {
            2 => Ok(()),
            n => Err(format!("R109: {n} camera stops, expected 2")),
        }
    })();
    app.hide().map_err(|e| e.to_string())?;
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    drop(ctl);
    drop(rt);
    result?;
    Ok(
        " (a scanned code in the field, a preview frame; then a lock: all empty, a late frame \
        dropped, both cameras stopped)"
            .into(),
    )
}

/// R101/R113 for Task 10: a change of the scan under a join request does not take the keyboard
/// from it. Through the bridge's own switch handlers on a real controller, with real clicks and
/// keys: "Scan QR code" opens the camera prompt; a request comes; the prompt's refusal brings the
/// field back under it; Escape declines the request. Then the camera runs; a request comes; the
/// camera's code fills the field and starts the join under it; Escape declines it. The sheet has
/// the keyboard then: Escape closes it.
fn scan_changes_keep_the_keyboard_with_a_join_request() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, _core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let camera = Arc::new(FakeCamera::default());
    *camera.access.lock().unwrap() = Some(CameraAccess::NotDetermined);
    let ctl = Arc::new(Mutex::new(c));
    lock(&ctl).set_camera(Arc::clone(&camera) as Arc<dyn ScanCamera>);
    let app = shown_window(Page::Main);
    bridge::install_scan_callbacks(&app, &ctl, &rt.handle());
    bridge::install_join_confirm_callbacks(&app, &ctl, &rt.handle());
    app.global::<JoinState>().on_cancel({
        let ctl = Arc::downgrade(&ctl);
        move || {
            if let Some(ctl) = ctl.upgrade() {
                lock(&ctl).cancel_join();
            }
        }
    });
    let request = |ctl: &Mutex<Ctl>, n: u64| {
        let followups = lock(ctl).handle_event(CoreEvent::JoinConfirm {
            request: JoinRequestId(n),
            device_name: "Mac B".into(),
            vault_name: "Work".into(),
            sas: Sas(123_456),
            relayed: false,
            vault: VaultId([7; 32]),
            peer: PeerId([8; 32]),
        });
        drop(followups);
    };
    let show = |ctl: &Mutex<Ctl>| {
        while let Ok(job) = jobs.try_recv() {
            job();
        }
        bridge::render(&app, &lock(ctl));
        settle();
    };
    let result = (|| -> Result<(), String> {
        lock(&ctl).open_join();
        show(&ctl);
        click(&app, &one_button(&app, "Scan QR code")?);
        if !app.global::<JoinState>().get_scanning() {
            return Err("\"Scan QR code\" does not show the camera prompt's state".into());
        }
        request(&ctl, 1);
        show(&ctl);
        camera.answer(false)?;
        show(&ctl);
        if app.global::<JoinState>().get_scan_text() != CAMERA_OFF {
            return Err("the refusal's text does not show".into());
        }
        press(&app, Key::Escape);
        if !lock(&ctl).ui.modals.is_empty() {
            return Err("after the refusal, Escape did not reach the join request".into());
        }

        *camera.access.lock().unwrap() = Some(CameraAccess::Authorized);
        show(&ctl);
        click(&app, &one_button(&app, "Scan QR code")?);
        let scan = scan_serial(&lock(&ctl));
        if !run_until(&jobs, &ctl, scan_running) {
            return Err("the camera does not run".into());
        }
        request(&ctl, 2);
        show(&ctl);
        camera.send_code(scan, "P2PASS1:NOTANINVITE")?;
        if !run_until(&jobs, &ctl, join_failed) {
            return Err("the scanned code's join does not end".into());
        }
        show(&ctl);
        if one_field(&app, "Invite code")?
            .accessible_value()
            .as_deref()
            != Some("P2PASS1:NOTANINVITE")
        {
            return Err("the scanned code is not in the field".into());
        }
        press(&app, Key::Escape);
        if !lock(&ctl).ui.modals.is_empty() {
            return Err("after the scanned code, Escape did not reach the join request".into());
        }
        show(&ctl);
        press(&app, Key::Escape);
        if lock(&ctl).ui.join.is_some() {
            return Err("the join sheet did not get the keyboard back: Escape left it open".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    drop(ctl);
    drop(rt);
    result?;
    Ok(
        " (camera prompt refused under a request: Escape declines it; a scanned code under a \
        request: Escape declines it; then Escape closes the sheet)"
            .into(),
    )
}

/// R118 (M2): "Scan QR code" by its accessible action (VoiceOver) hides the field, which had the
/// keyboard; the switch takes the keyboard as a click does, so Escape still closes the sheet.
fn the_switch_action_keeps_escape_for_the_sheet() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &two_vaults_vm());
    let cancels = Rc::new(RefCell::new(0));
    let join = app.global::<JoinState>();
    join.on_scan({
        let app = app.as_weak();
        move || {
            if let Some(app) = app.upgrade() {
                bridge::render_join(&app, Some(&join_scan_vm(true, CAMERA_RUNNING)));
            }
        }
    });
    join.on_cancel({
        let cancels = Rc::clone(&cancels);
        move || *cancels.borrow_mut() += 1
    });
    bridge::render_join(&app, Some(&join_scan_vm(false, "")));
    settle();
    let result = (|| -> Result<(), String> {
        one_button(&app, "Scan QR code")?.invoke_accessible_default_action();
        settle();
        if !app.global::<JoinState>().get_scanning() {
            return Err("the accessible action did not show the camera".into());
        }
        press(&app, Key::Escape);
        if *cancels.borrow() != 1 {
            return Err(
                "Escape did not reach the sheet: the keyboard stayed in the hidden field".into(),
            );
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    Ok(" (the accessible action shows the camera; Escape then closes the sheet)".into())
}

/// R118 (concern 11, M1): with no dialog in front, a real controller and the bridge's switch
/// handlers: a click on "Scan QR code", the camera's code, and the join runs (its completion is
/// held back); the switch that had the keyboard is disabled now, and Escape still cancels the
/// join.
fn escape_cancels_a_scanned_join() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, _core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let camera = Arc::new(FakeCamera::default());
    let ctl = Arc::new(Mutex::new(c));
    lock(&ctl).set_camera(Arc::clone(&camera) as Arc<dyn ScanCamera>);
    let app = shown_window(Page::Main);
    bridge::install_scan_callbacks(&app, &ctl, &rt.handle());
    app.global::<JoinState>().on_cancel({
        let ctl = Arc::downgrade(&ctl);
        move || {
            if let Some(ctl) = ctl.upgrade() {
                lock(&ctl).cancel_join();
            }
        }
    });
    let result = (|| -> Result<(), String> {
        lock(&ctl).open_join();
        bridge::render(&app, &lock(&ctl));
        settle();
        click(&app, &one_button(&app, "Scan QR code")?);
        let scan = scan_serial(&lock(&ctl));
        if !run_until(&jobs, &ctl, scan_running) {
            return Err("the camera does not run".into());
        }
        bridge::render(&app, &lock(&ctl));
        settle();
        camera.send_code(scan, "P2PASS1:SCANNEDCODE")?;
        // Only the code's closure: the join starts, and its end stays queued.
        let job = jobs
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "the code did not reach the UI thread")?;
        job();
        bridge::render(&app, &lock(&ctl));
        settle();
        if !app.global::<JoinState>().get_busy() {
            return Err("the scanned code's join does not run".into());
        }
        press(&app, Key::Escape);
        if lock(&ctl).ui.join.is_some() {
            return Err("Escape did not cancel the running join".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    drop(ctl);
    drop(rt);
    result?;
    Ok(" (Scan QR code by a click, the camera's code starts the join, Escape cancels it)".into())
}

/// R119 (amends R116): the camera's start succeeded, and its UI completion is queued (the event
/// loop has not run it) when the quit's first steps run (`bridge::quit_first_steps`, as main.rs
/// runs them). The camera stops at once, without that completion (which may never run at quit);
/// a later frame and the camera's code change nothing; the completion, run at last, adopts no
/// camera.
fn quit_stops_a_started_camera_in_a_queued_completion() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, _core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let camera = Arc::new(FakeCamera::default());
    let ctl = Arc::new(Mutex::new(c));
    lock(&ctl).set_camera(Arc::clone(&camera) as Arc<dyn ScanCamera>);
    let app = shown_window(Page::Main);
    let mut held = Vec::new();
    let result = (|| -> Result<(), String> {
        lock(&ctl).open_join();
        bridge::render(&app, &lock(&ctl));
        settle();
        AppController::scan_join(&ctl, &rt.handle());
        let scan = scan_serial(&lock(&ctl));
        // The start's completion, posted once the camera started: held, not run.
        held.push(
            jobs.recv_timeout(Duration::from_secs(5))
                .map_err(|_| "the start's completion was not posted")?,
        );
        bridge::show_frame(&app, &lock(&ctl), scan, preview_frame());
        settle();
        if app.global::<JoinState>().get_preview().size().width == 0 {
            return Err("no preview while the camera starts".into());
        }
        bridge::quit_first_steps(Some(&app), &mut lock(&ctl));
        settle();
        if camera.stops() != 1 {
            return Err(format!(
                "{} camera stops after the quit's first steps: the started camera waits in its \
                 queued UI completion",
                camera.stops()
            ));
        }
        camera.send_code(scan, "P2PASS1:LATECODE")?;
        bridge::show_frame(&app, &lock(&ctl), scan, preview_frame());
        settle();
        if app.global::<JoinState>().get_preview().size().width != 0 {
            return Err("a frame after the quit shows".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    // At last, the held completion and the posted code: nothing changes.
    for job in held {
        job();
    }
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    let (joined, stops) = (
        lock(&ctl).ui.join.as_ref().map(|s| {
            (
                s.code.is_empty(),
                s.filled,
                matches!(s.scan, ScanState::Running(_)),
            )
        }),
        camera.stops(),
    );
    drop(ctl);
    drop(rt);
    result?;
    if joined != Some((true, 0, false)) || stops != 1 {
        return Err(format!(
            "the late completion or code changed the sheet: {joined:?}, {stops} stops"
        ));
    }
    Ok(
        " (a started camera whose completion is queued at quit: it stops at once; the late frame, \
        code and completion change nothing)"
            .into(),
    )
}

/// R116: a camera whose start is slow. `start` says that it began (`began`), waits for
/// `release`, sends a code and returns a handle whose stop says so (`stopped`).
struct SlowCamera {
    began: Mutex<mpsc::Sender<()>>,
    release: Mutex<mpsc::Receiver<()>>,
    stopped: Mutex<mpsc::Sender<()>>,
}

impl ScanCamera for SlowCamera {
    fn access(&self) -> CameraAccess {
        CameraAccess::Authorized
    }

    fn request_access(&self, done: Box<dyn FnOnce(bool) + Send>) {
        done(true);
    }

    fn start(
        &self,
        _scan: u64,
        on_code: OnCode,
        _on_end: Box<dyn FnOnce() + Send>,
    ) -> Result<ScanHandle, StartError> {
        let _ = self.began.lock().unwrap().send(());
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10));
        on_code(Zeroizing::new("P2PASS1:LATECODE".into()));
        let stopped = self.stopped.lock().unwrap().clone();
        Ok(ScanHandle::new(move || {
            let _ = stopped.send(());
        }))
    }
}

/// R116 (quit and a late start): the quit's first steps (`bridge::quit_first_steps`, as main.rs
/// runs them) while the camera still starts. The preview of the starting scan empties at once
/// (no later render runs at quit); when the start returns, its camera stops on the blocking pool
/// with no UI-thread completion (the UI thread runs nothing more here); a later frame does not
/// show; and the code that the late camera sent changes nothing when its closure runs at last.
fn quit_stops_a_camera_that_starts_late() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, _core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let (began_tx, began) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let (stopped_tx, stopped) = mpsc::channel();
    let camera = Arc::new(SlowCamera {
        began: Mutex::new(began_tx),
        release: Mutex::new(release_rx),
        stopped: Mutex::new(stopped_tx),
    });
    let ctl = Arc::new(Mutex::new(c));
    lock(&ctl).set_camera(camera as Arc<dyn ScanCamera>);
    let app = shown_window(Page::Main);
    let result = (|| -> Result<(), String> {
        lock(&ctl).open_join();
        bridge::render(&app, &lock(&ctl));
        settle();
        AppController::scan_join(&ctl, &rt.handle());
        let scan = scan_serial(&lock(&ctl));
        began
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "the camera's start did not begin")?;
        bridge::render(&app, &lock(&ctl));
        bridge::show_frame(&app, &lock(&ctl), scan, preview_frame());
        settle();
        let join = app.global::<JoinState>();
        if join.get_preview().size().width == 0 {
            return Err("no preview while the camera starts".into());
        }

        // The quit; from here on the UI thread runs no posted closure.
        bridge::quit_first_steps(Some(&app), &mut lock(&ctl));
        settle();
        if join.get_preview().size().width != 0 {
            return Err("the preview stays after the quit's first steps".into());
        }
        release.send(()).map_err(|e| e.to_string())?;
        stopped.recv_timeout(Duration::from_secs(5)).map_err(|_| {
            "the camera that started after the quit did not stop (its stop waits for a \
             UI-thread completion)"
        })?;
        bridge::show_frame(&app, &lock(&ctl), scan, preview_frame());
        settle();
        if join.get_preview().size().width != 0 {
            return Err("a frame after the quit shows".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    // At last, the posted closures (the late code, the start's completion): nothing changes.
    let _ = release.send(());
    while let Ok(job) = jobs.try_recv() {
        job();
    }
    let joined = lock(&ctl)
        .ui
        .join
        .as_ref()
        .map(|s| (s.code.is_empty(), s.filled));
    drop(ctl);
    drop(rt);
    result?;
    if joined != Some((true, 0)) {
        return Err(format!("the late code reached the join field: {joined:?}"));
    }
    Ok(
        " (a starting camera at quit: the preview empties at once, the late camera stops with no \
        UI completion, a late frame and the late code change nothing)"
            .into(),
    )
}

// ---------------------------------------------------------------------------------- harness

// ------------------------------------------------- Task 11: menu bar, Settings → General, Tab

const SAVE_FAILED: &str = "Could not save the setting. Try again.";

/// Settings → General with the picker on 15 minutes and "Keep running in the menu bar when the
/// window closes" on (the default, read), nothing else.
fn auto_lock_vm() -> GeneralVm {
    let choice = |minutes: u32, label: &str| AutoLockChoice {
        minutes,
        label: label.into(),
    };
    GeneralVm {
        choices: vec![
            choice(1, "1 minute"),
            choice(5, "5 minutes"),
            choice(15, "15 minutes"),
            choice(30, "30 minutes"),
            choice(60, "60 minutes"),
            choice(0, "Never"),
        ],
        chosen: Some(2),
        keep_running_on: true,
        keep_running_enabled: true,
        ..GeneralVm::default()
    }
}

/// The Settings sheet on "General", showing `general`.
fn general_vm(general: GeneralVm) -> SettingsVm {
    let (sections, section) = settings_sections(SettingsSection::General);
    SettingsVm {
        sections,
        section,
        shown: SettingsSection::General,
        rows: Vec::new(),
        message: String::new(),
        general,
        apps: ConnectedAppsVm::default(),
    }
}

/// A recorder of callback calls, and makers of its handlers.
struct Calls(Rc<RefCell<Vec<String>>>);

impl Calls {
    fn new() -> Calls {
        Calls(Rc::new(RefCell::new(Vec::new())))
    }

    fn mark(&self, what: &'static str) -> impl Fn() + 'static {
        let calls = Rc::clone(&self.0);
        move || calls.borrow_mut().push(what.to_owned())
    }

    fn log(&self, prefix: &'static str) -> impl Fn(SharedString) + 'static {
        let calls = Rc::clone(&self.0);
        move |arg| calls.borrow_mut().push(format!("{prefix} {arg}"))
    }

    fn log_bool(&self, prefix: &'static str) -> impl Fn(bool) + 'static {
        let calls = Rc::clone(&self.0);
        move |arg| calls.borrow_mut().push(format!("{prefix} {arg}"))
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.borrow_mut())
    }
}

/// Shift+Tab.
fn back_tab(app: &AppWindow) {
    let window = app.window();
    window.dispatch_event(WindowEvent::KeyPressed {
        text: Key::Shift.into(),
    });
    key(app, Key::Tab);
    window.dispatch_event(WindowEvent::KeyReleased {
        text: Key::Shift.into(),
    });
    settle();
}

/// R123: the "Vault" menu's shortcuts reach the window's callbacks once per press, through the
/// menu bar (hidden here, as on macOS where it is the system's): ⌘L is the window's `lock` (also
/// from a focused field, which then gets no "l"; also on the lock screen: the controller decides,
/// R28), and ⌘, is `open-settings` on the main window only, not while "About sync" shows.
fn menu_actions_reach_their_callbacks() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &two_vaults_vm());
    settle();
    let calls = Calls::new();
    app.on_lock(calls.mark("lock"));
    app.on_unlock_password(calls.log("unlock"));
    let main = app.global::<MainState>();
    main.on_open_settings(calls.mark("settings"));
    main.on_search_edited(calls.log("search"));

    let result = (|| {
        command(&app, "l");
        command(&app, ",");
        // The search field has the keyboard: the menu takes ⌘L first.
        command(&app, "k");
        type_text(&app, "a");
        command(&app, "l");
        // "About sync" (the window's own sheet): ⌘, does nothing, ⌘L still locks.
        let help: Vec<_> = ElementHandle::find_by_accessible_label(&app, "About sync")
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Button))
            .collect();
        let [help] = help.as_slice() else {
            return Err(format!("{} \"About sync\" buttons", help.len()));
        };
        help.invoke_accessible_default_action();
        settle();
        command(&app, ",");
        command(&app, "l");
        press(&app, Key::Escape);
        command(&app, ",");
        // The lock screen: ⌘L reaches `lock`, ⌘, nothing; the field gets no "l".
        app.set_page(Page::Lock);
        settle();
        click(&app, &one_field(&app, "Master password")?);
        type_text(&app, "pw");
        command(&app, "l");
        command(&app, ",");
        press(&app, Key::Return);
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    let got = calls.take();
    let expected = [
        "lock",
        "settings",
        "search a",
        "lock",
        "lock",
        "settings",
        "lock",
        "unlock pw",
    ];
    if got != expected {
        return Err(format!("calls {got:?}, expected {expected:?}"));
    }
    Ok(" (⌘L ×4 = lock ×4, from the search field and the lock screen field too; ⌘, on the main window \
        only, not over About sync)"
        .into())
}

/// R124, R82: the auto-lock picker with the keyboard and the pointer: a click opens its menu,
/// Escape closes it, Space opens it again on the stored value, Down and Return choose the next
/// one (its key, the minutes, goes to `pick-auto-lock`); then Escape reaches the sheet. While a
/// set runs it does not open.
fn auto_lock_picker_works_with_the_keyboard() -> Result<String, String> {
    let app = shown_window(Page::Main);
    bridge::render_main(&app, &two_vaults_vm());
    bridge::render_settings(&app, Some(&general_vm(auto_lock_vm())));
    settle();
    let calls = Calls::new();
    let settings = app.global::<SettingsState>();
    settings.on_pick_auto_lock(calls.log("pick"));
    settings.on_close(calls.mark("close"));
    let result = (|| {
        let pickers: Vec<_> = ElementHandle::find_by_accessible_label(&app, "Lock after")
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Combobox))
            .collect();
        let [picker] = pickers.as_slice() else {
            return Err(format!("{} auto-lock pickers", pickers.len()));
        };
        if picker.accessible_value().as_deref() != Some("15 minutes") {
            return Err(format!("the picker shows {:?}", picker.accessible_value()));
        }
        let open = || {
            ElementHandle::find_by_accessible_label(&app, "30 minutes")
                .any(|e| e.accessible_role() == Some(AccessibleRole::RadioButton))
        };
        click(&app, picker);
        if !open() {
            return Err("a click did not open the menu".into());
        }
        press(&app, Key::Escape);
        if open() {
            return Err("Escape did not close the menu".into());
        }
        key(&app, " ");
        settle();
        if !open() {
            return Err("Space on the picker did not open the menu again".into());
        }
        press(&app, Key::DownArrow);
        press(&app, Key::Return);
        if open() {
            return Err("Return did not close the menu".into());
        }
        // The keyboard is back on the picker: Escape goes to the sheet.
        press(&app, Key::Escape);
        // A set runs: the picker is disabled.
        bridge::render_settings(
            &app,
            Some(&general_vm(GeneralVm {
                saving: true,
                ..auto_lock_vm()
            })),
        );
        settle();
        click(&app, picker);
        if open() {
            return Err("the picker opened while a set runs".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    let got = calls.take();
    if got != ["pick 30", "close"] {
        return Err(format!("calls {got:?}, expected [\"pick 30\", \"close\"]"));
    }
    Ok(
        " (click, Escape, Space, Down, Return → pick 30; Escape → close; disabled while saving)"
            .into(),
    )
}

/// R125, R8, R50: the three password fields of "Change master password". Return moves from the
/// current to the new to the confirmation, and there submits; the button submits too; each field
/// is concealed (no element exposes the typed text). A success (`password-cleared` + 1) empties
/// all three; a lock (a real controller: a new session, page Lock) empties the section and closes
/// the sheet, and no element exposes a typed password or a message.
fn change_password_fields_reach_the_callback_and_clear() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (mut c, rt, _core) = real_controller(dir.path())?;
    c.ui.settings = Some(SettingsSheet {
        section: SettingsSection::General,
        devices: None,
        error: None,
        read: 0,
        general: GeneralState {
            stored: Some(15),
            save_failed: true,
            password: PasswordState {
                problem: Some(PasswordProblem::Mismatch),
                ..PasswordState::default()
            },
            ..GeneralState::default()
        },
        apps: Default::default(),
    });
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    app.global::<SettingsState>().on_change_password({
        let calls = Rc::clone(&calls);
        move |old, new, confirm| {
            calls
                .borrow_mut()
                .push(format!("change {old}|{new}|{confirm}"));
        }
    });
    let result = (|| {
        let settings = app.global::<SettingsState>();
        if settings.get_auto_lock_error() != SAVE_FAILED
            || settings.get_confirm_error() != "The passwords do not match."
        {
            return Err("the section does not show its messages".into());
        }
        let current = one_field(&app, "Current master password")?;
        click(&app, &current);
        type_text(&app, "hunter2-old");
        press(&app, Key::Return);
        type_text(&app, "hunter2-new");
        press(&app, Key::Return);
        type_text(&app, "hunter2-again");
        // R8 (review M6): the full check of the three fields.
        let fields = [
            current.clone(),
            one_field(&app, "New master password")?,
            one_field(&app, "Confirm new master password")?,
        ];
        assert_fields_hidden(&app, &fields.iter().collect::<Vec<_>>())?;
        press(&app, Key::Return);
        // Task 13: the cards make the section taller than the 700 px window, and the element
        // search sees only what the body shows: the wheel scrolls to the end, where the button is.
        for _ in 0..10 {
            app.window().dispatch_event(WindowEvent::PointerScrolled {
                position: LogicalPosition::new(550.0, 350.0),
                delta_x: 0.0,
                delta_y: -400.0,
            });
            settle();
        }
        one_button(&app, "Change password")?.invoke_accessible_default_action();
        settle();

        // A success: the fields empty.
        if let Some(sheet) = c.ui.settings.as_mut() {
            sheet.general.password = PasswordState {
                changed: true,
                cleared: 1,
                ..PasswordState::default()
            };
        }
        bridge::render(&app, &c);
        settle();
        if settings.get_password_done() != "The master password was changed." {
            return Err("no success text".into());
        }
        one_button(&app, "Change password")?.invoke_accessible_default_action();
        settle();

        // Typed again, then a lock.
        click(&app, &one_field(&app, "Current master password")?);
        type_text(&app, "hunter2-late");
        c.lock();
        bridge::render(&app, &c);
        settle();
        let mut left: Vec<String> = [
            ("auto-lock error", settings.get_auto_lock_error()),
            ("current error", settings.get_current_error()),
            ("new error", settings.get_new_error()),
            ("confirm error", settings.get_confirm_error()),
            ("done", settings.get_password_done()),
            ("failure", settings.get_password_failure()),
        ]
        .into_iter()
        .filter(|(_, text)| !text.is_empty())
        .map(|(what, text)| format!("{what} {text:?}"))
        .collect();
        if settings.get_open() || settings.get_general_shown() {
            left.push("an open General section".into());
        }
        let choices = settings.get_auto_lock_choices().row_count();
        if choices > 0 {
            left.push(format!("{choices} auto-lock choices"));
        }
        let exposed = exposing(&app, &["hunter2"]);
        if exposed > 0 {
            left.push(format!("{exposed} elements that expose a typed password"));
        }
        if one_field(&app, "Current master password").is_ok() {
            left.push("the password field".into());
        }
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "after the lock the window still holds: {}",
                left.join(", ")
            ))
        }
    })();
    app.hide().map_err(|e| e.to_string())?;
    drop(c);
    drop(rt);
    result?;
    let got = calls.borrow().clone();
    let expected = [
        "change hunter2-old|hunter2-new|hunter2-again",
        "change hunter2-old|hunter2-new|hunter2-again",
        "change ||",
    ];
    if got != expected {
        return Err(format!("calls {got:?}, expected {expected:?}"));
    }
    Ok(
        " (Return, Return, Return and the button send the three texts, concealed; a success \
        empties them; a lock empties the section)"
            .into(),
    )
}

/// The sheet card labelled `title` (its accessible group): the one element with the role groupbox
/// and that label.
fn sheet_card(app: &AppWindow, title: &str) -> Result<ElementHandle, String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, title)
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Groupbox))
        .collect();
    match found.as_slice() {
        [card] => Ok(card.clone()),
        _ => Err(format!(
            "{} sheet cards are labelled {title:?}",
            found.len()
        )),
    }
}

/// The card of the sheet `title` draws its focus ring (R131): the pixel 1.5 logical px inside its
/// left edge, at half its height, has the accent colour (the ring is 2 px; the plain border is 1 px
/// of `border-strong`, with the card's own colour inside it). Light mode.
fn ring_shows(app: &AppWindow, title: &str) -> Result<bool, String> {
    let card = sheet_card(app, title)?;
    let at = card.absolute_position();
    let shot = app
        .window()
        .take_snapshot()
        .map_err(|e| format!("take_snapshot: {e}"))?;
    let x = ((at.x + 1.5) * SCALE) as usize;
    let y = ((at.y + card.size().height / 2.0) * SCALE) as usize;
    let pixel = shot.as_slice()[y * shot.width() as usize + x];
    // `Theme.accent` in light mode: #0E7C66.
    let accent = [0x0E_u8, 0x7C, 0x66];
    let near = [pixel.r, pixel.g, pixel.b]
        .iter()
        .zip(accent)
        .all(|(a, b)| a.abs_diff(b) <= 24);
    Ok(near)
}

/// Task 13 (Review Focus 3): at the minimum window (860x520) Settings → General and Devices keep
/// the card, "Done" and every element of the section inside the window, and the navigation is
/// 200 px wide (its rows are 180 px wide with 10 px on each side). The sheet body scrolls (the
/// card is bounded and the search sees only what the body shows), so the wheel scrolls from the
/// top down until each element is in view: it lies inside the card horizontally, and between the
/// card's top and "Done" vertically.
fn settings_fits_the_smallest_window() -> Result<String, String> {
    let (width, height) = (860.0_f32, 520.0_f32);
    let cases = [
        (
            "General",
            general_vm(GeneralVm {
                touch_id_on: true,
                touch_id_enabled: true,
                ..auto_lock_vm()
            }),
            vec![
                "Keep running in the menu bar when the window closes",
                "Lock after",
                "Unlock with Touch ID",
                "Current master password",
                "New master password",
                "Confirm new master password",
                "Change password",
            ],
        ),
        (
            "Devices",
            settings_vm(),
            vec!["Personal", "Mac A", "Mac B", "3f2a9c1e", "Work"],
        ),
    ];
    let mut report = Vec::new();
    for (name, vm, labels) in cases {
        let app = sized_window(Page::Main, width, height);
        show_main(&app, &two_vaults_vm());
        bridge::render_settings(&app, Some(&vm));
        settle();
        let card = sheet_card(&app, "Settings")?;
        let (card_at, card_size) = (card.absolute_position(), card.size());
        if card_at.x < 0.0
            || card_at.y < 0.0
            || card_at.x + card_size.width > width
            || card_at.y + card_size.height > height
        {
            return Err(format!(
                "{name}: the card is outside the window: {card_at:?} {card_size:?}"
            ));
        }
        let inside_x = |label: &str, at: LogicalPosition, w: f32| -> Result<(), String> {
            if at.x < card_at.x || at.x + w > card_at.x + card_size.width {
                return Err(format!(
                    "{name}: {label:?} is outside the card horizontally"
                ));
            }
            Ok(())
        };
        // The navigation: the radio button of each section, 180 px wide with a 10 px inset.
        let radios: Vec<_> = ["General", "Devices"]
            .iter()
            .map(|l| {
                ElementHandle::find_by_accessible_label(&app, l)
                    .find(|e| e.accessible_role() == Some(AccessibleRole::RadioButton))
                    .ok_or_else(|| {
                        format!(
                            "{name}: no radio button {l:?}; found {:?}",
                            ElementHandle::find_by_accessible_label(&app, l)
                                .map(|e| (e.accessible_role(), e.absolute_position(), e.size()))
                                .collect::<Vec<_>>()
                        )
                    })
            })
            .collect::<Result<_, _>>()?;
        for r in &radios {
            let nav = r.size().width + 20.0;
            if (nav - 200.0).abs() > 0.5 {
                return Err(format!("{name}: the navigation is {nav} px wide, not 200"));
            }
        }
        let done = one_button(&app, "Done")?;
        let (done_at, done_size) = (done.absolute_position(), done.size());
        if done_at.y + done_size.height > height || done_at.x + done_size.width > width {
            return Err(format!("{name}: Done is outside the window"));
        }
        let find = |label: &str| -> Result<ElementHandle, String> {
            let found: Vec<_> = ElementHandle::find_by_accessible_label(&app, label)
                .filter(|e| e.accessible_role() != Some(AccessibleRole::None))
                .collect();
            // A device row's text can show in the list behind too: the sheet's is the one
            // furthest to the right.
            found
                .into_iter()
                .max_by(|a, b| a.absolute_position().x.total_cmp(&b.absolute_position().x))
                .ok_or(format!("{name}: no element is labelled {label:?}"))
        };
        let wheel = |dy: f32| {
            app.window().dispatch_event(WindowEvent::PointerScrolled {
                position: LogicalPosition::new(width / 2.0, height / 2.0),
                delta_x: 0.0,
                delta_y: dy,
            });
            settle();
        };
        // The search sees only what the body shows: each element must come into view between the
        // card's top and "Done" while the wheel scrolls from the top down, and lie inside the
        // card horizontally.
        for _ in 0..40 {
            wheel(400.0);
        }
        for label in &labels {
            let mut shown = None;
            for _ in 0..60 {
                if let Ok(e) = find(label) {
                    let (at, size) = (e.absolute_position(), e.size());
                    inside_x(label, at, size.width)?;
                    if at.y >= card_at.y && at.y + size.height <= done_at.y {
                        shown = Some(e);
                        break;
                    }
                }
                wheel(-40.0);
            }
            if shown.is_none() {
                return Err(format!(
                    "{name}: {label:?} never comes inside the card above Done"
                ));
            }
        }
        report.push(format!("{name} fits"));
    }
    Ok(report.join(", "))
}

/// Final review F2: at the default window (1100x700) Settings → General shows all of its
/// controls with no scrolling: "Change password" lies inside the card, above "Done".
fn settings_general_fits_the_default_window() -> Result<String, String> {
    let app = sized_window(Page::Main, 1100.0, 700.0);
    show_main(&app, &two_vaults_vm());
    let vm = general_vm(GeneralVm {
        touch_id_on: true,
        touch_id_enabled: true,
        ..auto_lock_vm()
    });
    bridge::render_settings(&app, Some(&vm));
    settle();
    let card = sheet_card(&app, "Settings")?;
    let card_at = card.absolute_position();
    let done_at = one_button(&app, "Done")?.absolute_position();
    let button = one_button(&app, "Change password")?;
    let (at, size) = (button.absolute_position(), button.size());
    // Its card ends 14 px of padding and a 1 px border below it.
    if at.y < card_at.y || at.y + size.height + 15.0 > done_at.y {
        return Err(format!(
            "\"Change password\" ({} to {}) is not inside the sheet body ({} to {}) without scrolling",
            at.y,
            at.y + size.height,
            card_at.y,
            done_at.y
        ));
    }
    Ok(format!(
        " (\"Change password\" ends at {}, Done starts at {})",
        at.y + size.height,
        done_at.y
    ))
}

/// Final review F9: a vault head in Settings → Devices is drawn in upper case and has today's
/// text as its accessible label, in exactly one node: no element is labelled with the upper-case
/// text, and exactly one element inside the Settings card is labelled "Personal" (and one
/// "Work").
fn devices_vault_head_is_one_accessible_node() -> Result<String, String> {
    let app = sized_window(Page::Main, 1100.0, 700.0);
    show_main(&app, &two_vaults_vm());
    bridge::render_settings(&app, Some(&settings_vm()));
    settle();
    let card = sheet_card(&app, "Settings")?;
    let (card_at, card_size) = (card.absolute_position(), card.size());
    let in_card = |e: &ElementHandle| {
        let at = e.absolute_position();
        at.x >= card_at.x
            && at.x < card_at.x + card_size.width
            && at.y >= card_at.y
            && at.y < card_at.y + card_size.height
    };
    for head in ["Personal", "Work"] {
        let upper = head.to_uppercase();
        let shouted = ElementHandle::find_by_accessible_label(&app, &upper).count();
        if shouted != 0 {
            return Err(format!("{shouted} elements are labelled {upper:?}"));
        }
        let nodes = ElementHandle::find_by_accessible_label(&app, head)
            .filter(|e| in_card(e) && e.accessible_role() != Some(AccessibleRole::None))
            .count();
        if nodes != 1 {
            return Err(format!("{nodes} nodes in the card are labelled {head:?}"));
        }
    }
    Ok(" (one node for Personal, one for Work; none in upper case)".into())
}

/// Task 13 review: a vault name of 200 right-to-left letters, as a head in Settings → Devices,
/// stays inside the content: the pixels left of the content (the navigation column and the card's
/// padding) are the same as with a short name.
fn long_rtl_vault_name_stays_in_the_settings_content() -> Result<String, String> {
    let (width, height) = (1100.0_f32, 700.0_f32);
    // The pixels, the card's middle y, the content's left x and the card's left x.
    type Shot = (Vec<[u8; 3]>, f32, f32, f32);
    let shot = |name: &str| -> Result<Shot, String> {
        let app = sized_window(Page::Main, width, height);
        show_main(&app, &two_vaults_vm());
        let mut vm = settings_vm();
        vm.rows[0].text = name.into();
        bridge::render_settings(&app, Some(&vm));
        settle();
        let card = sheet_card(&app, "Settings")?;
        let (at, size) = (card.absolute_position(), card.size());
        let content = ElementHandle::find_by_accessible_label(&app, "Devices")
            .filter(|e| e.accessible_role() == Some(AccessibleRole::Text))
            .map(|e| e.absolute_position().x)
            .fold(0.0_f32, f32::max);
        let image = app
            .window()
            .take_snapshot()
            .map_err(|e| format!("take_snapshot: {e}"))?;
        let px: Vec<[u8; 3]> = image.as_slice().iter().map(|p| [p.r, p.g, p.b]).collect();
        Ok((px, at.y + size.height / 2.0, content, at.x))
    };
    let (short, mid, content, card_x) = shot("Personal")?;
    let long: String = "ש".repeat(200);
    let (long, ..) = shot(&long)?;
    let w = (width * SCALE) as usize;
    // From the card's left edge to 4 px before the content's left edge, over the card's height
    // around the heads (the navigation rows are the same in both).
    let (x0, x1) = (
        ((card_x + 4.0) * SCALE) as usize,
        ((content - 4.0) * SCALE) as usize,
    );
    let (y0, y1) = (
        ((mid - 150.0) * SCALE) as usize,
        ((mid + 150.0) * SCALE) as usize,
    );
    let mut differing = 0;
    for y in y0..y1 {
        for x in x0..x1 {
            if short[y * w + x] != long[y * w + x] {
                differing += 1;
            }
        }
    }
    if differing > 0 {
        return Err(format!(
            "{differing} pixels left of the content differ with a long right-to-left name"
        ));
    }
    Ok("no pixel left of the content changes".into())
}

/// Task 12 (Review Focus 4): the invite sheet with a real-length code (568 characters) keeps its
/// card and its footer button inside the window at 1100x700 and at 860x520, and the code's box
/// (fixed height, scrolling) is at most 120 px high.
fn invite_code_box_keeps_the_sheet_in_the_window() -> Result<String, String> {
    let mut report = Vec::new();
    for (width, height) in [(1100.0_f32, 700.0_f32), (860.0, 520.0)] {
        let app = sized_window(Page::Main, width, height);
        bridge::render_main(&app, &folders_vm());
        bridge::render_invite(&app, Some(&invite_vm()));
        settle();
        let inside = |what: &str, e: &ElementHandle| -> Result<(), String> {
            let (at, size) = (e.absolute_position(), e.size());
            if at.x < 0.0 || at.y < 0.0 || at.x + size.width > width || at.y + size.height > height
            {
                return Err(format!(
                    "{what} is outside the {width}x{height} window: at {at:?}, size {size:?}"
                ));
            }
            Ok(())
        };
        inside("the sheet card", &sheet_card(&app, "Invite a device")?)?;
        inside("the Close button", &one_button(&app, "Close")?)?;
        let boxes: Vec<_> =
            ElementHandle::find_by_element_id(&app, "InviteSheet::code-box").collect();
        let [code_box] = boxes.as_slice() else {
            return Err(format!("{} code boxes at {width}x{height}", boxes.len()));
        };
        let high = code_box.size().height;
        if !(high > 0.0 && high <= 120.0) {
            return Err(format!(
                "the code box is {high} px high at {width}x{height}"
            ));
        }
        report.push(format!("{width}x{height}: box {high} px"));
    }
    Ok(report.join(", "))
}

/// R126, R131 (R43): Tab and Shift+Tab stay in the open sheet, and the wrap stop is usable. The
/// stop is the card itself: an accessible group labelled with the sheet's title (a `FocusScope`),
/// which draws a focus ring while it (or the end stop after the last item) has the keyboard.
///
/// - The name dialog (enabled footer): Tab goes field, Cancel, Create, the card (ring), field;
///   Shift+Tab goes field, the card (ring), Create, Cancel, field. Escape reaches the sheet after
///   every step; typing lands in the field after a full turn each way.
/// - Settings → General with its footer disabled (a password change runs: Done, the button and
///   the fields are disabled): from the sheet's own focus, Shift+Tab gives the ring, the next
///   Shift+Tab reaches the last enabled item (the auto-lock picker: Space opens it); Tab from
///   there gives the ring, the next Tab reaches the section list (Down, Return choose Devices).
/// - Settings with Done enabled: Shift+Tab, Shift+Tab reach Done (Space closes).
fn sheets_keep_tab_inside() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let calls = Calls::new();
    let main = app.global::<MainState>();
    main.on_cancel_create_vault(calls.mark("cancel"));
    main.on_create_vault(calls.log("create"));
    main.on_search_edited(calls.log("search"));
    let settings = app.global::<SettingsState>();
    settings.on_close(calls.mark("close"));
    let sections = Rc::new(RefCell::new(Vec::<i32>::new()));
    settings.on_select_section({
        let sections = Rc::clone(&sections);
        move |i| sections.borrow_mut().push(i)
    });
    let result = (|| {
        bridge::render_main(
            &app,
            &MainVm {
                create_vault: Some(CreateVaultForm::default()),
                ..two_vaults_vm()
            },
        );
        settle();
        let card = sheet_card(&app, "New vault")?;
        if card.type_name().as_deref() != Some("FocusScope") {
            return Err(format!(
                "the labelled card is a {:?}, not the focus stop",
                card.type_name()
            ));
        }
        let field = || one_field(&app, "Vault name");
        let mut rings = Vec::new();
        for back in [false, true] {
            for _ in 0..4 {
                if back {
                    back_tab(&app);
                } else {
                    press(&app, Key::Tab);
                }
                rings.push(ring_shows(&app, "New vault")?);
                press(&app, Key::Escape);
            }
            type_text(&app, if back { "y" } else { "x" });
        }
        let expected = [false, false, true, false, true, false, false, false];
        if rings != expected {
            return Err(format!(
                "name dialog rings {rings:?}, expected {expected:?}"
            ));
        }
        let value = field()?.accessible_value();
        if value.as_deref() != Some("xy") {
            return Err(format!(
                "the name field holds {value:?} after a turn each way, not \"xy\""
            ));
        }
        let cancels = calls.take();
        if cancels != vec!["cancel"; 8] {
            return Err(format!("name dialog: {cancels:?}, expected 8 cancels"));
        }

        // Settings → General while a password change runs: the footer is disabled.
        bridge::render_main(&app, &two_vaults_vm());
        bridge::render_settings(
            &app,
            Some(&general_vm(GeneralVm {
                busy: true,
                ..auto_lock_vm()
            })),
        );
        settle();
        if sheet_card(&app, "Settings")?.type_name().as_deref() != Some("FocusScope") {
            return Err("the Settings card is not the focus stop".into());
        }
        back_tab(&app);
        if !ring_shows(&app, "Settings")? {
            return Err("busy Settings: Shift+Tab from the sheet shows no ring".into());
        }
        back_tab(&app);
        key(&app, " ");
        settle();
        let picker_open = ElementHandle::find_by_accessible_label(&app, "30 minutes")
            .any(|e| e.accessible_role() == Some(AccessibleRole::RadioButton));
        if !picker_open {
            return Err(
                "busy Settings: the second Shift+Tab did not reach the auto-lock picker".into(),
            );
        }
        press(&app, Key::Escape);
        press(&app, Key::Tab);
        if !ring_shows(&app, "Settings")? {
            return Err("busy Settings: Tab from the picker shows no ring".into());
        }
        press(&app, Key::Tab);
        press(&app, Key::DownArrow);
        press(&app, Key::Return);
        if *sections.borrow() != [1] {
            return Err(format!(
                "busy Settings: the Tab after the ring did not reach the section list ({:?})",
                sections.borrow()
            ));
        }

        // Done enabled: the second Shift+Tab reaches it. (Each search makes the window's items
        // follow the model, as a drawn frame does in the app: the sheet goes, then a new one.)
        bridge::render_settings(&app, None);
        settle();
        if sheet_card(&app, "Settings").is_ok() {
            return Err("the Settings sheet did not close".into());
        }
        bridge::render_settings(&app, Some(&general_vm(auto_lock_vm())));
        settle();
        // The new sheet exists (the search makes its items, as a drawn frame does in the app).
        sheet_card(&app, "Settings")?;
        back_tab(&app);
        if !ring_shows(&app, "Settings")? {
            return Err("Settings: Shift+Tab from the sheet shows no ring".into());
        }
        back_tab(&app);
        key(&app, " ");
        settle();
        let closes = calls.take();
        if closes != ["close"] {
            return Err(format!(
                "Settings: Shift+Tab twice and Space gave {closes:?}, expected one close"
            ));
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    Ok(
        " (the card, a labelled FocusScope, is the wrap stop and shows its ring; name dialog: a \
        turn of 4 Tab and 4 Shift+Tab, Escape after each; Settings busy: Shift+Tab reaches the \
        picker, Tab reaches the section list; Done enabled: Shift+Tab twice reaches Done)"
            .into(),
    )
}

/// R126 (Task 9 carry): when a join request or the no-ack message leaves and an edit form is open
/// (no sheet), the form's first field takes the keyboard, not the page.
fn the_form_takes_the_keyboard_after_a_join_request() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let result = (|| {
        bridge::render_main(&app, &with_detail(4, login_detail()));
        bridge::render_edit(&app, Some(&login_form_with_generator()), None, None);
        settle();
        // The form's fields exist (the search visits, and so makes, the items of the form, as a
        // drawn frame does in the app).
        one_field(&app, "Title")?;
        let edit = app.global::<EditState>();
        for (what, confirm, notice) in [
            ("a join request", Some(join_confirm_vm()), None),
            (
                "the no-ack message",
                None,
                Some(NoticeVm {
                    device: "Mac B".into(),
                    vault: "Personal".into(),
                    label: "Mac B was added to Personal but may not have received the key.".into(),
                }),
            ),
        ] {
            let before = edit.get_title();
            bridge::render_join_confirm(&app, confirm.as_ref(), notice.as_ref());
            settle();
            bridge::render_join_confirm(&app, None, None);
            settle();
            type_text(&app, "x");
            let after = edit.get_title();
            if after.len() != before.len() + 1 || !after.contains('x') {
                return Err(format!(
                    "after {what} left, typing gave the title {after:?} (was {before:?})"
                ));
            }
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    Ok(
        " (a join request, then the no-ack message, over a Login form: the Title takes the typing)"
            .into(),
    )
}

/// R138 (Claude N1): a reversal at a wrap stop stays in the sheet. Tab to the ring (the card),
/// then Shift+Tab, reaches the last enabled item; Shift+Tab to the end stop (the ring), then Tab,
/// reaches the first item. Escape reaches the sheet after each step. With an enabled footer (the
/// name dialog), a disabled one (Settings during a password change), and in a join request over
/// the Settings sheet (a front dialog).
fn tab_reversals_stay_in_the_sheet() -> Result<String, String> {
    let app = shown_window(Page::Main);
    let calls = Calls::new();
    let main = app.global::<MainState>();
    main.on_cancel_create_vault(calls.mark("cancel"));
    main.on_create_vault(calls.log("create"));
    main.on_search_edited(calls.log("search"));
    let settings = app.global::<SettingsState>();
    settings.on_close(calls.mark("close"));
    let sections = Rc::new(RefCell::new(Vec::<i32>::new()));
    settings.on_select_section({
        let sections = Rc::clone(&sections);
        move |i| sections.borrow_mut().push(i)
    });
    let confirm = app.global::<JoinConfirmState>();
    confirm.on_allow(calls.log("allow"));
    confirm.on_decline(calls.log("decline"));
    let escape = |what: &'static str| -> Result<(), String> {
        press(&app, Key::Escape);
        let got = calls.take();
        if got.len() != 1 {
            return Err(format!(
                "{what}: Escape gave {got:?}, not one call of the sheet"
            ));
        }
        Ok(())
    };
    let result = (|| {
        // The name dialog: the field has the keyboard.
        bridge::render_main(
            &app,
            &MainVm {
                create_vault: Some(CreateVaultForm::default()),
                ..two_vaults_vm()
            },
        );
        settle();
        sheet_card(&app, "New vault")?;
        // Tab, Tab, Tab: Cancel, Create, the ring. Then Shift+Tab: Create (Space creates).
        for _ in 0..3 {
            press(&app, Key::Tab);
        }
        if !ring_shows(&app, "New vault")? {
            return Err("name dialog: no ring after three Tab".into());
        }
        back_tab(&app);
        escape("name dialog, Shift+Tab after the ring")?;
        key(&app, " ");
        settle();
        if calls.take() != ["create "] {
            return Err("name dialog: Shift+Tab after the ring did not reach Create".into());
        }
        // Shift+Tab, Shift+Tab, Shift+Tab: Cancel, the field, the ring. Then Tab: the field.
        for _ in 0..3 {
            back_tab(&app);
        }
        if !ring_shows(&app, "New vault")? {
            return Err("name dialog: no ring after Shift+Tab from the field".into());
        }
        press(&app, Key::Tab);
        escape("name dialog, Tab after the ring")?;
        type_text(&app, "z");
        if one_field(&app, "Vault name")?.accessible_value().as_deref() != Some("z") {
            return Err("name dialog: Tab after the ring did not reach the field".into());
        }
        if !calls.take().is_empty() {
            return Err("name dialog: a key reached the window behind".into());
        }

        // Settings → General during a password change: the footer is disabled.
        bridge::render_main(&app, &two_vaults_vm());
        settle();
        bridge::render_settings(
            &app,
            Some(&general_vm(GeneralVm {
                busy: true,
                ..auto_lock_vm()
            })),
        );
        settle();
        sheet_card(&app, "Settings")?;
        // Tab: the ring (the card). Shift+Tab: the last enabled item, the auto-lock picker.
        press(&app, Key::Tab);
        if !ring_shows(&app, "Settings")? {
            return Err("busy Settings: no ring after Tab from the sheet".into());
        }
        back_tab(&app);
        escape("busy Settings, Shift+Tab after the ring")?;
        key(&app, " ");
        settle();
        let picker_open = ElementHandle::find_by_accessible_label(&app, "30 minutes")
            .any(|e| e.accessible_role() == Some(AccessibleRole::RadioButton));
        if !picker_open {
            return Err("busy Settings: Shift+Tab after the ring did not reach the picker".into());
        }
        press(&app, Key::Escape);
        // Shift+Tab from the picker: the menu bar switch, the section list (the first item), then
        // the ring of the card. Then Tab: the first item, the section list.
        back_tab(&app);
        back_tab(&app);
        back_tab(&app);
        if !ring_shows(&app, "Settings")? {
            return Err("busy Settings: no ring after Shift+Tab from the picker".into());
        }
        press(&app, Key::Tab);
        escape("busy Settings, Tab after the ring")?;
        press(&app, Key::DownArrow);
        press(&app, Key::Return);
        if *sections.borrow() != [1] {
            return Err(format!(
                "busy Settings: Tab after the ring did not reach the section list ({:?})",
                sections.borrow()
            ));
        }

        // A join request over the Settings sheet: the dialog has the keyboard.
        bridge::render_join_confirm(&app, Some(&join_confirm_vm()), None);
        settle();
        sheet_card(&app, JOIN_TEXT)?;
        // The dialog's own scope has the keyboard: Tab gives the ring; Shift+Tab then reaches its
        // last enabled item, Allow.
        press(&app, Key::Tab);
        if !ring_shows(&app, JOIN_TEXT)? {
            return Err("join request: no ring after Tab".into());
        }
        back_tab(&app);
        escape("join request, Shift+Tab after the ring")?;
        key(&app, " ");
        settle();
        if calls.take() != ["allow 7"] {
            return Err("join request: Shift+Tab after the ring did not reach Allow".into());
        }
        // Shift+Tab, Shift+Tab: Decline, then the ring at the end; then Tab: the first item,
        // Decline.
        back_tab(&app);
        back_tab(&app);
        if !ring_shows(&app, JOIN_TEXT)? {
            return Err("join request: no ring after Shift+Tab from Decline".into());
        }
        press(&app, Key::Tab);
        escape("join request, Tab after the ring")?;
        key(&app, " ");
        settle();
        if calls.take() != ["decline 7"] {
            return Err("join request: Tab after the ring did not reach Decline".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result?;
    Ok(
        " (name dialog, busy Settings, a join request over Settings: Tab to the ring then \
        Shift+Tab reaches the last enabled item; Shift+Tab to the ring then Tab reaches the \
        first; Escape reaches the sheet after each)"
            .into(),
    )
}

/// R128: AppKit posts `NSWorkspaceWillSleepNotification` on the main thread, and the observer
/// has no queue: the hook locks at once there (the Mac may sleep before a posted closure runs).
/// Called here as AppKit would, on this harness's main thread, with no event loop: when it
/// returns, core is locked and the window shows the lock screen.
fn the_sleep_hook_locks_at_once_on_the_main_thread() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (c, rt, core) = real_controller(dir.path())?;
    let ctl = Arc::new(Mutex::new(c));
    let app = shown_window(Page::Main);
    bridge::render(&app, &lock(&ctl));
    settle();
    let hook = bridge::sleep_hook(&app, &ctl);
    hook();
    let result = (|| {
        let state = core.lock_state();
        if state != p2pass_desktop::core_api::LockState::Locked {
            return Err(format!("after the hook core is {state:?}"));
        }
        if lock(&ctl).ui.page != CtlPage::Lock {
            return Err("after the hook the controller is not on the lock screen".into());
        }
        if app.get_page() != Page::Lock {
            return Err("after the hook the window does not show the lock screen".into());
        }
        Ok(())
    })();
    app.hide().map_err(|e| e.to_string())?;
    drop(ctl);
    drop(rt);
    result?;
    Ok(" (core locked, page Lock rendered, before the hook returned)".into())
}

/// A controller on the main window with a due idle lock, and a vault selected: the `Unlocked` event
/// seeds the idle check's record (as the window's unlock does), then an hour passes with no check
/// (a missed interval). The stretch is then at least 30 minutes whatever the real idle time of the
/// Mac (the larger of `I` and `3600 - I`), so the next check locks with the default 15 minutes.
fn due_lock_controller(dir: &Path) -> Result<(Arc<Mutex<Ctl>>, Rt, Core), String> {
    let (mut c, rt, core) = real_controller(dir)?;
    let vault = core.vault().create("Work").map_err(|e| e.to_string())?;
    c.ui.selected_vault = Some(vault);
    let _ = c.handle_event(CoreEvent::Unlocked);
    c.advance_clock(Duration::from_secs(3_600));
    Ok((Arc::new(Mutex::new(c)), rt, core))
}

/// After a callback that opens a panel: no panel opened (`bridge::panels_opened` is still
/// `opened`), and the idle check locked (core locked, the controller on the lock screen).
fn locked_with_no_panel(ctl: &Mutex<Ctl>, core: &Core, opened: u64) -> Result<(), String> {
    let panels = bridge::panels_opened() - opened;
    if panels != 0 {
        return Err(format!("{panels} panel(s) opened"));
    }
    let state = core.lock_state();
    if state != p2pass_desktop::core_api::LockState::Locked {
        return Err(format!("core is {state:?}: no idle check locked"));
    }
    if lock(ctl).ui.page != CtlPage::Lock {
        return Err("the controller is not on the lock screen".into());
    }
    Ok(())
}

/// Codex Minor 3 (fix round 4): each callback that opens a modal panel (`rfd`) runs the idle check
/// first, and a due lock opens no panel: "Save to file" of the detail, "Load from file…" and "Add
/// file field…" of a Secret form (each with a file field to load, so that without the check the
/// panel would open). Through the bridge's own handlers (`bridge::install_file_callbacks`); a test
/// build never opens a real panel, it counts the openings (`bridge::panels_opened`).
fn a_due_lock_opens_no_panel() -> Result<String, String> {
    type Invoke = fn(&AppWindow, i32);
    let actions: [(&str, Invoke); 3] = [
        ("Save to file", |app, _| {
            app.global::<DetailState>()
                .invoke_save_file("field".into(), "keystore.p12".into());
        }),
        ("Load from file…", |app, field| {
            app.global::<SecretEditState>().invoke_load_file(field);
        }),
        ("Add file field…", |app, _| {
            app.global::<SecretEditState>().invoke_add_field(true);
        }),
    ];
    for (name, invoke) in actions {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (ctl, rt, core) = due_lock_controller(dir.path())?;
        let field = {
            let mut c = lock(&ctl);
            let _ = c.new_entry(Kind::Secret);
            let _ = c.secret_add_field(true);
            match c.ui.edit.as_ref().map(|f| &f.kind) {
                Some(KindForm::Secret(form)) => form.fields.len() - 1,
                _ => return Err(format!("{name}: no Secret form")),
            }
        };
        if lock(&ctl).file_target(field).is_none() {
            return Err(format!("{name}: the form has no file field to load"));
        }
        let app = shown_window(Page::Main);
        bridge::install_file_callbacks(&app, &ctl, &rt.handle());
        bridge::render(&app, &lock(&ctl));
        settle();
        let opened = bridge::panels_opened();
        invoke(&app, i32::try_from(field).map_err(|e| e.to_string())?);
        let result = locked_with_no_panel(&ctl, &core, opened);
        app.hide().map_err(|e| e.to_string())?;
        drop(ctl);
        drop(rt);
        result.map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(" (save, load and add file field: the check locked, no panel opened)".into())
}

/// Codex Minor 3 (fix round 4): every activation of the app runs the idle check, also for a
/// window that shows (the close button did not hide it, so no show runs its check): a due lock
/// locks at the activation. The posted half of the bridge's activation hook
/// (`bridge::app_activated`), called as the event loop would, with no ticket (no show).
fn an_activation_of_a_shown_window_runs_the_idle_check() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (ctl, rt, core) = due_lock_controller(dir.path())?;
    let app = shown_window(Page::Main);
    bridge::render(&app, &lock(&ctl));
    settle();
    let opened = bridge::panels_opened();
    bridge::app_activated(&app, &ctl, &rt.handle(), None);
    let result = locked_with_no_panel(&ctl, &core, opened).and_then(|()| {
        if app.get_page() == Page::Lock {
            Ok(())
        } else {
            Err("the window does not show the lock screen".into())
        }
    });
    app.hide().map_err(|e| e.to_string())?;
    drop(ctl);
    drop(rt);
    result?;
    Ok(" (the activation's check locked; the window shows the lock screen)".into())
}

static OPTIONS: OnceLock<Options> = OnceLock::new();

thread_local! {
    static RESULTS: RefCell<Results> = RefCell::new(Results::default());
}

#[derive(Default)]
struct Results {
    selected: usize,
    /// Cases that the filters left out.
    filtered: usize,
    passed: usize,
    failed: Vec<String>,
}

/// The libtest options that matter here.
#[derive(Default, Debug)]
struct Options {
    filters: Vec<String>,
    skips: Vec<String>,
    exact: bool,
    list: bool,
    help: bool,
}

impl Options {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
        let mut options = Options::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) if flag.starts_with('-') => {
                    (flag.to_owned(), Some(value.to_owned()))
                }
                _ => (arg.clone(), None),
            };
            let mut value = || {
                inline
                    .clone()
                    .or_else(|| args.next())
                    .ok_or_else(|| format!("{flag} needs a value"))
            };
            match flag.as_str() {
                "--skip" => options.skips.push(value()?),
                "--test-threads" | "--logfile" | "--format" | "--color" | "--shuffle-seed"
                | "-Z" => {
                    value()?;
                }
                // `-Z<value>`, joined (`-Zunstable-options`).
                f if f.starts_with("-Z") => {}
                "--exact" => options.exact = true,
                "--list" => options.list = true,
                "-h" | "--help" => options.help = true,
                // The other libtest flags change nothing here.
                "--include-ignored"
                | "--ignored"
                | "--force-run-in-process"
                | "--exclude-should-panic"
                | "--test"
                | "--bench"
                | "--nocapture"
                | "--no-capture"
                | "--show-output"
                | "-q"
                | "--quiet"
                | "--report-time"
                | "--ensure-time"
                | "--shuffle"
                | "--fail-fast" => {}
                f if f.starts_with('-') => return Err(format!("unknown option {f}")),
                _ => options.filters.push(arg),
            }
        }
        Ok(options)
    }

    fn selects(&self, name: &str) -> bool {
        let hit = |pattern: &String| {
            if self.exact {
                name == pattern
            } else {
                name.contains(pattern.as_str())
            }
        };
        (self.filters.is_empty() || self.filters.iter().any(hit)) && !self.skips.iter().any(hit)
    }
}

fn options() -> &'static Options {
    OPTIONS.get().expect("main sets the options")
}

/// Runs one named check if the options select it, and records the outcome. `Ok` carries a note
/// for the log line.
fn check(name: &str, run: impl FnOnce() -> Result<String, String>) {
    if select(name) {
        record(name, run());
    }
}

/// True when the options select `name` and the run is not `--list`; counts the selection, or
/// the case as filtered out.
fn select(name: &str) -> bool {
    if !options().selects(name) {
        RESULTS.with_borrow_mut(|r| r.filtered += 1);
        return false;
    }
    RESULTS.with_borrow_mut(|r| r.selected += 1);
    if options().list {
        println!("{name}: test");
        return false;
    }
    true
}

fn record(name: &str, outcome: Result<String, String>) {
    RESULTS.with_borrow_mut(|r| match outcome {
        Ok(note) => {
            println!("{name} ... ok{note}");
            r.passed += 1;
        }
        Err(why) => {
            println!("{name} ... FAILED: {why}");
            r.failed.push(name.to_owned());
        }
    });
}

/// Draws a new window after `setup`, light and then dark, and compares each with
/// `tests/snapshots/<name>-{light,dark}.png`. `setup` runs once; the dark snapshot is of the
/// same window after `set-dark(true)` and `settle()`, so colour animations have ended.
fn snapshot(name: &str, setup: impl FnOnce(&AppWindow)) {
    snapshot_with(name, setup, |_| Ok(()));
}

/// `snapshot` at the logical size `width` x `height` (the goldens of the minimum window).
fn snapshot_sized(name: &str, width: f32, height: f32, setup: impl FnOnce(&AppWindow)) {
    snapshot_checked(name, width, height, setup, |_| Ok(()), |_, _| Ok(()));
}

/// `snapshot`, with `shown` run once after the window is shown (for input: clicks, typing). An
/// `Err` of `shown` fails both variants.
fn snapshot_with(
    name: &str,
    setup: impl FnOnce(&AppWindow),
    shown: impl FnOnce(&AppWindow) -> Result<(), String>,
) {
    snapshot_checked(name, WIDTH, HEIGHT, setup, shown, |_, _| Ok(()));
}

/// `snapshot_with`, and `content` checks each variant's shot before it is compared with (or, in
/// update mode, written as) its golden (R117: a golden must show what the case draws).
fn snapshot_checked(
    name: &str,
    width: f32,
    height: f32,
    setup: impl FnOnce(&AppWindow),
    shown: impl FnOnce(&AppWindow) -> Result<(), String>,
    content: impl Fn(&AppWindow, &SharedPixelBuffer<Rgba8Pixel>) -> Result<(), String>,
) {
    if !select(name) {
        return;
    }
    let app = new_window();
    // The scale factor first: `set_size` turns the logical size into pixels with it.
    app.window()
        .dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: SCALE,
        });
    app.window()
        .set_size(slint::LogicalSize::new(width, height));
    setup(&app);
    app.invoke_set_dark(false);
    app.show().expect("show the headless window");
    if let Err(why) = shown(&app) {
        for variant in ["light", "dark"] {
            record(&format!("{name}-{variant}"), Err(why.clone()));
        }
        app.hide().expect("hide the headless window");
        return;
    }
    for (variant, dark) in [("light", false), ("dark", true)] {
        let file = format!("{name}-{variant}");
        app.invoke_set_dark(dark);
        settle();
        let outcome = app
            .window()
            .take_snapshot()
            .map_err(|e| format!("take_snapshot failed: {e}"))
            .and_then(|shot| {
                content(&app, &shot)?;
                compare(&file, &shot, (width, height))
            });
        record(&file, outcome);
    }
    app.hide().expect("hide the headless window");
}

fn finish() {
    RESULTS.with_borrow(|r| {
        if r.selected + r.filtered == 0 {
            println!("snapshots: no case to run");
            std::process::exit(1);
        }
        if options().list {
            return;
        }
        if r.selected == 0 {
            // R21: as libtest, filters that select no case pass.
            println!("\nsnapshots: 0 passed; {} filtered out", r.filtered);
            return;
        }
        println!(
            "\nsnapshots: {} passed, {} failed; {} filtered out",
            r.passed,
            r.failed.len(),
            r.filtered
        );
        if !r.failed.is_empty() {
            println!("failed: {}", r.failed.join(", "));
            std::process::exit(1);
        }
    });
}

fn settle() {
    CLOCK_MS.fetch_add(SETTLE.as_millis() as u64, Ordering::Relaxed);
    slint::platform::update_timers_and_animations();
}

fn update_mode() -> bool {
    std::env::var_os("P2PASS_UPDATE_SNAPSHOTS").is_some_and(|v| v == "1")
}

fn golden_path(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(format!("{file}.png"))
}

/// Pixels of two RGBA8 buffers of one size that differ by more than `CHANNEL_TOLERANCE` in a
/// channel.
fn differing_pixels(expected: &[u8], actual: &[u8]) -> usize {
    expected
        .as_chunks::<4>()
        .0
        .iter()
        .zip(actual.as_chunks::<4>().0)
        .filter(|(a, b)| {
            a.iter()
                .zip(b.iter())
                .any(|(x, y)| x.abs_diff(*y) > CHANNEL_TOLERANCE)
        })
        .count()
}

/// `Ok` carries a note for the log line.
fn compare(
    file: &str,
    shot: &SharedPixelBuffer<Rgba8Pixel>,
    logical: (f32, f32),
) -> Result<String, String> {
    let (width, height) = (shot.width(), shot.height());
    let expected = ((logical.0 * SCALE) as u32, (logical.1 * SCALE) as u32);
    if (width, height) != expected {
        return Err(format!(
            "snapshot is {width}x{height}, expected {}x{}; {}",
            expected.0,
            expected.1,
            write_debug(file, shot, None)
        ));
    }
    let golden = golden_path(file);
    if update_mode() {
        write_png(&golden, width, height, shot.as_bytes())?;
        return Ok(format!(" (golden written: {})", golden.display()));
    }
    let (golden_width, golden_height, pixels) = read_png(&golden)
        .map_err(|e| format!("{e}; run with P2PASS_UPDATE_SNAPSHOTS=1 to create the golden"))?;
    if (golden_width, golden_height) != (width, height) {
        return Err(format!(
            "golden is {golden_width}x{golden_height}, snapshot is {width}x{height}; {}",
            write_debug(file, shot, None)
        ));
    }
    let count = differing_pixels(&pixels, shot.as_bytes());
    if count <= MAX_DIFFERING_PIXELS {
        return Ok(String::new());
    }
    Err(format!(
        "{count} pixels differ by more than {CHANNEL_TOLERANCE} in a channel (at most \
         {MAX_DIFFERING_PIXELS} may); {}",
        write_debug(file, shot, Some(&pixels))
    ))
}

/// Writes the drawing, and with the golden a diff (differing pixels red, the rest faded), to
/// `$CARGO_TARGET_TMPDIR/snapshots/`. Returns their paths, or why one was not written, for the
/// failure message.
fn write_debug(file: &str, shot: &SharedPixelBuffer<Rgba8Pixel>, golden: Option<&[u8]>) -> String {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("snapshots");
    let (width, height) = (shot.width(), shot.height());
    let mut notes = Vec::new();
    let actual = dir.join(format!("{file}.png"));
    notes.push(match write_png(&actual, width, height, shot.as_bytes()) {
        Ok(()) => format!("actual: {}", actual.display()),
        Err(e) => format!("actual not written ({e})"),
    });
    if let Some(golden) = golden {
        let mut diff = Vec::with_capacity(golden.len());
        for (g, s) in golden
            .as_chunks::<4>()
            .0
            .iter()
            .zip(shot.as_bytes().as_chunks::<4>().0)
        {
            if g.iter()
                .zip(s)
                .any(|(x, y)| x.abs_diff(*y) > CHANNEL_TOLERANCE)
            {
                diff.extend_from_slice(&[0xFF, 0x00, 0x00, 0xFF]);
            } else {
                diff.extend(g[..3].iter().map(|c| 0xC0 + c / 4));
                diff.push(0xFF);
            }
        }
        let path = dir.join(format!("{file}.diff.png"));
        notes.push(match write_png(&path, width, height, &diff) {
            Ok(()) => format!("diff: {}", path.display()),
            Err(e) => format!("diff not written ({e})"),
        });
    }
    notes.join("; ")
}

fn write_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| format!("write {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| fail(&e))?;
    }
    let file = File::create(path).map_err(|e| fail(&e))?;
    let mut encoder = png::Encoder::new(BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| fail(&e))?;
    writer.write_image_data(rgba).map_err(|e| fail(&e))?;
    writer.finish().map_err(|e| fail(&e))
}

/// Width, height and RGBA8 bytes.
fn read_png(path: &Path) -> Result<(u32, u32, Vec<u8>), String> {
    let fail = |e: &dyn std::fmt::Display| format!("read {}: {e}", path.display());
    let file = File::open(path).map_err(|e| fail(&e))?;
    let mut reader = png::Decoder::new(BufReader::new(file))
        .read_info()
        .map_err(|e| fail(&e))?;
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| fail(&"the golden is too large"))?;
    let mut pixels = vec![0; size];
    let info = reader.next_frame(&mut pixels).map_err(|e| fail(&e))?;
    if (info.color_type, info.bit_depth) != (png::ColorType::Rgba, png::BitDepth::Eight) {
        return Err(fail(&"the golden is not 8-bit RGBA"));
    }
    pixels.truncate(info.buffer_size());
    Ok((info.width, info.height, pixels))
}

/// R50, review N1 for Task 12: the lock screen's Touch ID attempt (its button busy, the password
/// field and Unlock disabled) and the Touch ID part of Settings → General (the switch, its line,
/// its failure text) go with a new session: after a lock, `render` shows the button idle and the
/// field enabled, and leaves Settings' Touch ID flags off and its strings blank.
fn touch_id_state_clears_on_lock() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let keystore = MemoryKeyStore::default();
    keystore.set_biometric_available(true);
    let (c, rt, core) = real_controller_on(dir.path(), Arc::new(NoPost), keystore.clone())?;
    core.biometric().enroll().map_err(|e| e.to_string())?;
    let ctl = Arc::new(Mutex::new(c));
    let mut c = lock(&ctl);
    let _ = c.show_touch_id_status(BiometricStatus::Enrolled);
    c.ui.settings = Some(SettingsSheet {
        section: SettingsSection::General,
        devices: None,
        error: None,
        read: 0,
        general: GeneralState {
            touch_id_failed: true,
            ..GeneralState::default()
        },
        apps: Default::default(),
    });
    let app = shown_window(Page::Main);
    bridge::render(&app, &c);
    settle();
    let settings = app.global::<SettingsState>();
    if !(settings.get_touch_id_on() && settings.get_touch_id_enabled())
        || settings.get_touch_id_error().is_empty()
    {
        return Err("Settings → General does not show the Touch ID switch and its text".into());
    }

    // The lock screen while a Touch ID attempt runs (its prompt is the double's; this runtime
    // posts no completion).
    c.lock();
    drop(c);
    AppController::unlock_touch_id(&ctl, &rt.handle());
    let mut c = lock(&ctl);
    bridge::render(&app, &c);
    settle();
    let busy = one_button(&app, "Waiting for Touch ID…")?;
    let field = one_field(&app, "Master password")?;
    if !app.get_touch_id_busy()
        || busy.accessible_enabled() != Some(false)
        || field.accessible_enabled() != Some(false)
    {
        return Err("the Touch ID attempt does not show, or the field is enabled".into());
    }
    if settings.get_touch_id_on()
        || settings.get_touch_id_enabled()
        || !settings.get_touch_id_line().is_empty()
        || !settings.get_touch_id_error().is_empty()
    {
        return Err("Settings' Touch ID part kept its state on the lock screen".into());
    }

    // ⌘L on the lock screen: a new session; the lock frees the attempt (R152).
    c.lock();
    bridge::render(&app, &c);
    settle();
    let idle = one_button(&app, "Unlock with Touch ID")?;
    let field = one_field(&app, "Master password")?;
    if app.get_touch_id_busy()
        || idle.accessible_enabled() != Some(true)
        || field.accessible_enabled() != Some(true)
    {
        return Err("the new session left the Touch ID attempt shown or the field disabled".into());
    }
    Ok(
        " (an attempt, then ⌘L: the button idle, the field enabled; Settings' Touch ID part blank)"
            .into(),
    )
}

/// The switch "Keep running in the menu bar when the window closes" calls `set-keep-running` with
/// the other value; a disabled switch calls nothing.
fn keep_running_switch_reaches_its_callback() -> Result<String, String> {
    const LABEL: &str = "Keep running in the menu bar when the window closes";
    let calls = Calls::new();
    let app = shown_window(Page::Main);
    show_main(&app, &two_vaults_vm());
    let settings = app.global::<SettingsState>();
    let switched = Rc::clone(&calls.0);
    settings.on_set_keep_running(move |on| {
        switched.borrow_mut().push(format!("set-keep-running {on}"));
    });
    bridge::render_settings(&app, Some(&general_vm(auto_lock_vm())));
    settle();
    let on = switch(&app, LABEL)?;
    if on.accessible_checked() != Some(true) {
        return Err("the switch does not show on".into());
    }
    click(&app, &on);
    settle();
    bridge::render_settings(
        &app,
        Some(&general_vm(GeneralVm {
            keep_running_on: false,
            keep_running_enabled: false,
            ..auto_lock_vm()
        })),
    );
    settle();
    click(&app, &switch(&app, LABEL)?);
    settle();
    let seen = calls.0.borrow().clone();
    if seen != ["set-keep-running false"] {
        return Err(format!("the calls were {seen:?}"));
    }
    Ok(" (the switch asks for off; a disabled switch calls nothing)".into())
}

/// Task 12: "Unlock with Touch ID" calls `unlock-touch-id`, the Touch ID switch calls
/// `set-touch-id` with the other value, and a disabled switch calls nothing.
fn touch_id_controls_reach_their_callbacks() -> Result<String, String> {
    let calls = Calls::new();
    let app = shown_window(Page::Lock);
    app.set_touch_id(true);
    app.on_unlock_touch_id(calls.mark("unlock-touch-id"));
    settle();
    click(&app, &one_button(&app, "Unlock with Touch ID")?);
    settle();

    show_main(&app, &two_vaults_vm());
    let settings = app.global::<SettingsState>();
    let switched = Rc::clone(&calls.0);
    settings.on_set_touch_id(move |on| switched.borrow_mut().push(format!("set-touch-id {on}")));
    bridge::render_settings(
        &app,
        Some(&general_vm(GeneralVm {
            touch_id_enabled: true,
            ..auto_lock_vm()
        })),
    );
    settle();
    click(&app, &switch(&app, "Unlock with Touch ID")?);
    settle();
    bridge::render_settings(
        &app,
        Some(&general_vm(GeneralVm {
            touch_id_on: true,
            touch_id_enabled: false,
            ..auto_lock_vm()
        })),
    );
    settle();
    click(&app, &switch(&app, "Unlock with Touch ID")?);
    settle();
    let seen = calls.0.borrow().clone();
    if seen != ["unlock-touch-id", "set-touch-id true"] {
        return Err(format!("the calls were {seen:?}"));
    }
    Ok(" (Unlock with Touch ID; the switch asks for on; a disabled switch calls nothing)".into())
}

/// Task 11, R11: on the lock screen (Touch ID shown) the Tab order is the field, the Unlock
/// arrow, then Touch ID (the eye is no stop); and a click on the arrow does not take the keyboard
/// from the field.
fn lock_keeps_the_tab_order_and_the_field_focus() -> Result<String, String> {
    let make = || {
        let app = shown_window(Page::Lock);
        app.set_touch_id(true);
        let calls = Calls::new();
        // The log records the password argument (a test value): "unlock x".
        app.on_unlock_password(calls.log("unlock"));
        app.on_unlock_touch_id(calls.mark("touch-id"));
        settle();
        (app, calls)
    };
    let start = |app: &AppWindow| {
        if let Ok(field) = one_field(app, "Master password") {
            click(app, &field);
        }
    };
    let observe = |_: &AppWindow, calls: &Calls| calls.take();
    let stops = tab_stops(&make, &start, &observe, 2);
    if stops != [vec!["unlock ".to_owned()], vec!["touch-id".to_owned()]] {
        return Err(format!(
            "from the field the Tab stops are {stops:?}, expected the Unlock arrow, then Touch ID"
        ));
    }

    let (app, calls) = make();
    start(&app);
    let arrow = one_button(&app, "Unlock")?;
    click(&app, &arrow);
    settle();
    if calls.take() != ["unlock "] {
        return Err("a click on the arrow did not unlock".into());
    }
    // The text goes to the field only if it still has the keyboard; Return in the field then
    // sends it. If the click had focused the arrow, Return would send an empty password.
    type_text(&app, "x");
    press(&app, Key::Return);
    settle();
    let seen = calls.take();
    if seen != ["unlock x"] {
        return Err(format!(
            "after the click the typing did not reach the field: {seen:?}"
        ));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(
        " (field, Unlock arrow, Touch ID; a click on the arrow leaves the keyboard in the field)"
            .into(),
    )
}

// ------------------------------------- browser extension Task 9: the pairing dialog

/// The pairing dialog of "Work laptop", with "Personal" ticked.
fn pairing_vm() -> PairingVm {
    PairingVm {
        title: "Connect Chrome?".into(),
        text: "Chrome (Work laptop) wants to connect to p2pass.".into(),
        vaults: vec![
            (vault_id(1), "Personal".into(), true),
            (vault_id(2), "Work".into(), false),
        ],
    }
}

/// The one check box labelled `label`.
fn checkbox(app: &AppWindow, label: &str) -> Result<ElementHandle, String> {
    let found: Vec<_> = ElementHandle::find_by_accessible_label(app, label)
        .filter(|e| e.accessible_role() == Some(AccessibleRole::Checkbox))
        .collect();
    match found.as_slice() {
        [checkbox] => Ok(checkbox.clone()),
        _ => Err(format!(
            "{} check boxes are labelled {label:?}",
            found.len()
        )),
    }
}

/// Design 2026-11-19 §8: the pairing dialog through the bridge's own handlers
/// (`bridge::install_connect_callbacks`) on a real controller. Its check boxes show what the
/// controller has (`controlled`): a click that the controller refuses ticks nothing; clicks tick
/// and untick the vault, with the render after each; a new dialog that replaces an open one shows
/// nothing ticked. Allow sends the ticked vault, and Escape is Don't Allow. A 512-byte vault name
/// elides in the card.
fn pairing_dialog_reaches_the_controller() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, _jobs) = mpsc::channel::<Job>();
    let (mut c, rt, _core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let (personal, work, long) = (vault_id(1), vault_id(2), vault_id(3));
    let long_name = "W".repeat(512);
    let view = |id: VaultId, name: &str| VaultView {
        summary: VaultSummary {
            id,
            name: name.into(),
            entry_count: 0,
            quarantined: 0,
            allow_relay: false,
            forked: Vec::new(),
        },
        folders: Vec::new(),
        no_folder: 0,
        others: false,
    };
    c.ui.vaults = vec![
        view(personal, "Personal"),
        view(work, "Work"),
        view(long, &long_name),
    ];
    let (reply, mut answer) = PairingReply::for_test();
    let _ = c.open_pairing(PairingId(1), "Work laptop".into(), reply);
    let ctl = Arc::new(Mutex::new(c));
    let app = shown_window(Page::Main);
    bridge::render(&app, &lock(&ctl));
    settle();
    let result = (|| {
        // A toggle that changes nothing (no render follows): the box does not flip by itself.
        app.global::<PairingState>().on_toggle(|_| {});
        click(&app, &checkbox(&app, "Work")?);
        settle();
        if checkbox(&app, "Work")?.accessible_checked() != Some(false) {
            return Err("a refused click ticked the box".into());
        }
        bridge::install_connect_callbacks(&app, &ctl, &rt.handle());
        let ticked = |label: &str| -> Result<(bool, bool), String> {
            let shown = checkbox(&app, label)?.accessible_checked() == Some(true);
            let vault = if label == "Work" { work } else { personal };
            let held = lock(&ctl)
                .pairing_vm()
                .ok_or("the dialog is gone")?
                .vaults
                .iter()
                .any(|(v, _, t)| *v == vault && *t);
            Ok((shown, held))
        };
        if !app.global::<PairingState>().get_open() {
            return Err("the dialog does not show".into());
        }
        if ticked("Work")? != (false, false) || ticked("Personal")? != (false, false) {
            return Err("a vault is ticked at the start".into());
        }
        for (step, want) in [(1, true), (2, false), (3, true)] {
            click(&app, &checkbox(&app, "Work")?);
            settle();
            if ticked("Work")? != (want, want) {
                return Err(format!(
                    "after click {step} the box and the controller show {:?}, expected {want}",
                    ticked("Work")?
                ));
            }
        }
        // A new dialog in place of the open one, with no click: nothing shows ticked.
        let (reply, second) = PairingReply::for_test();
        let _ = lock(&ctl).open_pairing(PairingId(2), "Work laptop".into(), reply);
        bridge::render(&app, &lock(&ctl));
        settle();
        let dropped = answer.try_recv() == Err(oneshot::error::TryRecvError::Closed);
        if !app.global::<PairingState>().get_open() || !dropped {
            return Err("the first dialog was not replaced without an answer".into());
        }
        let mut answer = second;
        if ticked("Work")? != (false, false) {
            return Err(format!(
                "the new dialog shows {:?} for Work, expected not ticked",
                ticked("Work")?
            ));
        }
        click(&app, &checkbox(&app, "Work")?);
        settle();
        let card = one_button(&app, "Allow")?;
        let edge = card.absolute_position().x + card.size().width;
        let row = checkbox(&app, &long_name)?;
        if row.absolute_position().x + row.size().width > edge + 0.5 {
            return Err("the 512-byte vault name runs out of the card".into());
        }
        click(&app, &card);
        settle();
        if answer.try_recv() != Ok(Some(vec![work])) {
            return Err("Allow did not send the ticked vault".into());
        }
        if app.global::<PairingState>().get_open() {
            return Err("the dialog stays after Allow".into());
        }

        // A third dialog, after the window closed the last one: nothing ticked. With the
        // keyboard (R126, R131): Tab to "Work" (the card, "Personal", "Work"), then Space twice.
        // Each Space toggles through the controller, and the keyboard stays on the box: the
        // second Space unticks it again. Escape then reaches the sheet: Don't Allow.
        let (reply, mut answer) = PairingReply::for_test();
        let _ = lock(&ctl).open_pairing(PairingId(3), "Chrome".into(), reply);
        bridge::render(&app, &lock(&ctl));
        settle();
        if ticked("Work")? != (false, false) {
            return Err("the third dialog shows Work ticked".into());
        }
        for _ in 0..3 {
            press(&app, Key::Tab);
        }
        for (space, want) in [(1, true), (2, false)] {
            key(&app, " ");
            settle();
            if ticked("Work")? != (want, want) || ticked("Personal")? != (false, false) {
                return Err(format!(
                    "after Space {space} on Work: Work {:?}, Personal {:?}, expected Work {want}",
                    ticked("Work")?,
                    ticked("Personal")?
                ));
            }
        }
        press(&app, Key::Escape);
        if answer.try_recv() != Ok(None) {
            return Err("Escape did not send Don't Allow".into());
        }
        if app.global::<PairingState>().get_open() {
            return Err("the dialog stays after Escape".into());
        }
        Ok(" (a refused click, ticks that follow the controller, a replaced dialog, Allow, Tab and Space twice, Escape, a long name)".to_owned())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result
}

// ------------------------------- browser extension Task 10: Settings › Connected apps

/// Settings › Connected apps with two browsers: "Work laptop" with "Personal", and "Chrome" (the
/// default name) with "Work".
fn connected_apps_vm() -> SettingsVm {
    let row = |n: u8, label: &str, personal: bool, work: bool| ClientRowVm {
        id: ClientId([n; 16]),
        label: label.into(),
        vaults: vec![
            (vault_id(1), "Personal".into(), personal),
            (vault_id(2), "Work".into(), work),
        ],
    };
    let (sections, section) = settings_sections(SettingsSection::ConnectedApps);
    SettingsVm {
        sections,
        section,
        shown: SettingsSection::ConnectedApps,
        rows: Vec::new(),
        message: String::new(),
        general: GeneralVm::default(),
        apps: ConnectedAppsVm {
            rows: vec![
                row(1, "Work laptop", true, false),
                row(2, "Chrome", false, true),
            ],
            message: String::new(),
        },
    }
}

/// Design 2026-11-19 §8: Settings › Connected apps through the bridge's own handlers
/// (`bridge::install_connect_callbacks`) on a real controller and core. The browser's row shows
/// its label and its vaults as core has them (`controlled` check boxes). With the keyboard (R126,
/// R131, the Task 9 lesson): Tab to the "Work" check box, then Space twice. Each Space changes the
/// browser's vaults in core, the box follows the controller, and the keyboard stays on the box:
/// the rows change in place, so the second Space unticks it again. "Remove…" asks with the
/// browser's label; the confirm removes it in core, and the section says that no browser is
/// connected. A lock empties the section (R50: no label stays in the global).
fn connected_apps_reach_the_controller() -> Result<String, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (tx, jobs) = mpsc::channel::<Job>();
    let (c, rt, core) = real_controller_with(dir.path(), Arc::new(ChannelPost(tx)))?;
    let e = |e: p2pass_desktop::core_api::Error| e.to_string();
    let personal = core.vault().create("Personal").map_err(e)?;
    let work = core.vault().create("Work").map_err(e)?;
    let (client, _) = core
        .clients()
        .create(ClientKind::Browser, "Work laptop", &[personal])
        .map_err(e)?;
    let ctl = Arc::new(Mutex::new(c));
    let handle = rt.handle();
    AppController::run_followups(&ctl, &handle, vec![Followup::ReloadVaults]);
    if !run_until(&jobs, &ctl, |c| c.ui.vaults.len() == 2) {
        return Err("the vault list did not load".into());
    }
    AppController::open_settings(&ctl, &handle);
    let followups = lock(&ctl).select_settings_section(2);
    AppController::run_followups(&ctl, &handle, followups);
    // The tick of `vault` in the first browser row of the controller.
    let held = |c: &Ctl, vault: VaultId| -> Option<bool> {
        let vm = c.settings_vm()?;
        let row = vm.apps.rows.first()?;
        row.vaults
            .iter()
            .find(|(v, _, _)| *v == vault)
            .map(|(_, _, ticked)| *ticked)
    };
    if !run_until(&jobs, &ctl, |c| held(c, personal) == Some(true)) {
        return Err("the browser did not load".into());
    }
    let app = shown_window(Page::Main);
    bridge::install_connect_callbacks(&app, &ctl, &handle);
    bridge::render(&app, &lock(&ctl));
    settle();
    let result = (|| {
        let shown = |label: &str| -> Result<bool, String> {
            Ok(checkbox(&app, label)?.accessible_checked() == Some(true))
        };
        if ElementHandle::find_by_accessible_label(&app, "Work laptop")
            .next()
            .is_none()
        {
            return Err("the row does not show the browser's label".into());
        }
        if !shown("Personal")? || shown("Work")? {
            return Err("the row does not show the browser's vaults".into());
        }
        // The sheet, its card, the section list, "Remove…", "Personal", "Work".
        for _ in 0..5 {
            press(&app, Key::Tab);
        }
        for (space, want) in [(1, true), (2, false)] {
            key(&app, " ");
            settle();
            if !run_until(&jobs, &ctl, |c| held(c, work) == Some(want)) {
                return Err(format!(
                    "Space {space} did not reach the controller: Work {:?}, expected {want}",
                    held(&lock(&ctl), work)
                ));
            }
            bridge::render(&app, &lock(&ctl));
            settle();
            let stored = core
                .clients()
                .get(client)
                .map_err(e)?
                .ok_or("the browser is gone")?
                .vaults;
            if shown("Work")? != want || stored.contains(&work) != want || !shown("Personal")? {
                return Err(format!(
                    "after Space {space}: the box {}, core {stored:?}, expected Work {want}",
                    shown("Work")?
                ));
            }
        }

        click(&app, &one_button(&app, "Remove…")?);
        let text = lock(&ctl).confirm_vm().map(|c| c.text);
        if text.as_deref()
            != Some("Remove Chrome (Work laptop)? It must connect again before it can fill.")
        {
            return Err(format!("\"Remove…\" asks {text:?}"));
        }
        AppController::confirm_modal(&ctl, &handle);
        let gone = |c: &Ctl| c.settings_vm().is_some_and(|vm| vm.apps.rows.is_empty());
        if !run_until(&jobs, &ctl, gone) {
            return Err("the confirm did not take the row away".into());
        }
        bridge::render(&app, &lock(&ctl));
        settle();
        if core.clients().get(client).map_err(e)?.is_some() {
            return Err("the confirm did not remove the browser in core".into());
        }
        if ElementHandle::find_by_accessible_label(&app, "No browser is connected.")
            .next()
            .is_none()
        {
            return Err("the empty section does not say \"No browser is connected.\"".into());
        }

        // A new browser, then a lock: nothing of it stays in the global.
        core.clients()
            .create(ClientKind::Browser, "Lab browser", &[work])
            .map_err(e)?;
        let followups = lock(&ctl).handle_event(CoreEvent::ClientsChanged);
        AppController::run_followups(&ctl, &handle, followups);
        if !run_until(&jobs, &ctl, |c| held(c, work) == Some(true)) {
            return Err("the new browser did not load".into());
        }
        bridge::render(&app, &lock(&ctl));
        settle();
        lock(&ctl).lock();
        bridge::render(&app, &lock(&ctl));
        settle();
        let settings = app.global::<SettingsState>();
        if settings.get_apps().row_count() != 0
            || settings.get_apps_message() != ""
            || ElementHandle::find_by_accessible_label(&app, "Lab browser")
                .next()
                .is_some()
        {
            return Err("the section keeps the browser after a lock".into());
        }
        Ok(" (label and ticks from core, Tab and Space twice in place, Remove… and its confirm, the empty text, a lock)".to_owned())
    })();
    app.hide().map_err(|e| e.to_string())?;
    result
}

/// Design §8: the browser's label is its own text (64 bytes, here right-to-left) and a vault name
/// can be 512 bytes. At the smallest window (860x520) the label, "Remove…" and the long vault's
/// check box stay inside the Settings card.
fn connected_apps_long_names_stay_in_the_card() -> Result<String, String> {
    let app = sized_window(Page::Main, 860.0, 520.0);
    show_main(&app, &two_vaults_vm());
    let label = "ש".repeat(32);
    let vault = "W".repeat(512);
    let mut vm = connected_apps_vm();
    vm.apps.rows.truncate(1);
    vm.apps.rows[0].label = label.clone();
    vm.apps.rows[0].vaults[1].1 = vault.clone();
    bridge::render_settings(&app, Some(&vm));
    settle();
    let card = sheet_card(&app, "Settings")?;
    let edge = card.absolute_position().x + card.size().width;
    let text = ElementHandle::find_by_accessible_label(&app, &label)
        .next()
        .ok_or("the label does not show")?;
    let mut report = Vec::new();
    for (what, element) in [
        ("the label", text),
        ("Remove…", one_button(&app, "Remove…")?),
        ("the long vault", checkbox(&app, &vault)?),
    ] {
        let right = element.absolute_position().x + element.size().width;
        if right > edge + 0.5 {
            return Err(format!(
                "{what} ends at {right}, past the card's edge at {edge}"
            ));
        }
        report.push(format!("{what} ends at {right:.0}"));
    }
    app.hide().map_err(|e| e.to_string())?;
    Ok(format!(
        " ({}; the card ends at {edge:.0})",
        report.join(", ")
    ))
}
