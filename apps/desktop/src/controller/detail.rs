//! The detail pane: its view model, its rows, the one-time code, and the reveal of a concealed
//! value.
//!
//! Reads (R13, R23, R49). Every read of an item is `entry().get` on the blocking pool
//! (`dispatch_blocking_finally`), applied only in the session it started in and only while the
//! item is still the selected one: the detail (on a selection, and when the entries of its vault
//! change), a reveal, a copy and the fill of an edit form. A concealed value is never part of the
//! detail (§7): each reveal reads the item again and keeps the value only in `UiState.revealed`;
//! each copy reads it again too. The detail keeps the one-time code secret while the item shows:
//! the code changes every second.
//!
//! The previous password (browser extension design G7, §8). The detail read of a Login also
//! reads `entry().previous_password` in the same blocking call; the old password is wiped there,
//! and only the line "Changed <time>" comes back: a "Previous password" row under the password,
//! masked, with Show and Copy. Show and Copy of that row read `previous_password` again, with the
//! rules of every other row (R53, the clipboard clear). No row when there is no previous password
//! or it is empty.
//!
//! `get` errors (R11). `NotFound` for an item that the list still shows (no usable record):
//! "This item could not be read on this device." and the list reloads; for an item that the list
//! no longer shows (deleted elsewhere): the selection goes. `Schema`, `Storage` and the other
//! errors: the same text. `Locked`: nothing (its `Locked` event shows the lock screen).

use std::fmt;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::entries::{DELETE_REFUSED, unix_now};
use super::forms::can_edit;
use super::secret;
use super::sync_details::sync_time_text;
use super::{AppController, Followup};
use crate::core_api::{
    Core, Entry, EntryBody, EntryId, Error, Kind, Result, Transport, VaultId, code,
};
use crate::platform::local_offset_secs;
use crate::runtime::RtHandle;

/// A concealed value in the detail: always six dots, so the length does not show.
pub(super) const MASK: &str = "••••••";
const UNREADABLE: &str = "This item could not be read on this device.";
/// The row of a Login's previous password (design G7, §8). Its value is not in the item: Show
/// and Copy read it with `entry().previous_password`.
pub(super) const PREVIOUS_PASSWORD: &str = "previous_password";
const PREVIOUS_LABEL: &str = "Previous password";
const LOST_VERSION: &str = "Another version of this item was saved on another device at the same \
                            time. It is stored but not shown.";

/// One row of the detail. `field` names it for reveal and copy; `value` is what shows: "••••••"
/// for a concealed value. `file`: a Secret's bytes value, with "Save to file" (its `value` is the
/// size, R65). `note`: a second line under the value (the "Previous password" row's
/// "Changed <time>"); none for every other row. The `Debug` output leaves the value out.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldRow {
    pub field: String,
    pub label: String,
    pub value: String,
    pub concealed: bool,
    pub copyable: bool,
    pub multiline: bool,
    pub file: bool,
    pub note: Option<String>,
}

impl FieldRow {
    /// The one-time code row: the window shows the current code (`DetailVm.totp`) in it.
    pub fn is_code(&self) -> bool {
        self.field == TOTP_CODE
    }

    /// The value breaks anywhere, not only at spaces: a concealed value (when revealed) and the
    /// public key of an SSH key are long runs without spaces.
    pub fn wraps_anywhere(&self) -> bool {
        self.concealed || self.field == PUBLIC_KEY
    }
}

impl fmt::Debug for FieldRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldRow")
            .field("field", &self.field)
            .field("label", &self.label)
            .field("concealed", &self.concealed)
            .finish_non_exhaustive()
    }
}

/// The one-time code of a Login (§8): the code and the seconds it holds. `valid` is false when
/// the stored secret gives no code; the code is empty then. The `Debug` output leaves it out.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpVm {
    pub code: String,
    pub seconds_left: u32,
    pub valid: bool,
}

impl fmt::Debug for TotpVm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpVm")
            .field("seconds_left", &self.seconds_left)
            .field("valid", &self.valid)
            .finish_non_exhaustive()
    }
}

/// The detail pane. `lost_version`: the notice of a lost parallel edit (§4.4, SQ27). `error`:
/// the read failed (R11); the rows are empty then. `can_edit`: the kind has an edit form here.
/// `confirm_on_use`: the line of a Secret whose flag is on (R64); none when it is off.
/// `can_move`: "Move to vault…" shows (Task 8, R72: another vault is open). `moving`: the item's
/// move to another vault runs (R81): its actions show disabled.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DetailVm {
    pub title: String,
    pub kind: Kind,
    pub rows: Vec<FieldRow>,
    pub folder_name: Option<String>,
    pub lost_version: Option<String>,
    pub totp: Option<TotpVm>,
    pub error: Option<String>,
    pub can_edit: bool,
    pub confirm_on_use: Option<String>,
    pub can_move: bool,
    pub moving: bool,
}

/// One read of the detail on the blocking pool (`load_detail`): the item and, for a Login with a
/// previous password, the line of its row ("Changed <time>"). The old password is not in it. No
/// `Debug`: the item holds secrets.
pub struct DetailRead {
    entry: Entry,
    previous: Option<String>,
}

/// The item of the detail pane: what its last read gave, without the concealed values. No
/// `Debug`: it holds the one-time code secret.
pub struct EntryDetail {
    pub vault: VaultId,
    pub entry: EntryId,
    /// `None` until the first read ends, and after a failed read.
    pub(super) view: Option<View>,
    failed: Option<Failure>,
    /// R68: core refused to delete the item; the pane says so instead of its other message.
    pub(super) delete_refused: bool,
}

pub(super) struct View {
    pub(super) kind: Kind,
    pub(super) title: String,
    folder: Option<EntryId>,
    pub(super) rows: Vec<FieldRow>,
    totp: Option<Zeroizing<String>>,
    updated_at: u64,
    /// A Secret whose `confirm_on_use` is on.
    confirm_on_use: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// No usable record (R11), or the item is gone.
    NotFound,
    /// `Schema`, `Storage` or another error.
    Other,
}

impl EntryDetail {
    /// The item while its first read runs.
    pub fn loading(vault: VaultId, entry: EntryId) -> EntryDetail {
        EntryDetail {
            vault,
            entry,
            view: None,
            failed: None,
            delete_refused: false,
        }
    }

    /// The item as its read gave it: every value but the concealed ones (and the one-time code
    /// secret, which the code needs).
    pub fn of(vault: VaultId, entry: &Entry) -> EntryDetail {
        let totp = match &entry.body {
            EntryBody::Login(l) => l
                .totp_secret
                .as_ref()
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.clone())),
            _ => None,
        };
        EntryDetail {
            vault,
            entry: entry.entry_id,
            view: Some(View {
                kind: entry.kind(),
                title: entry.body.title().to_owned(),
                folder: entry.folder,
                rows: rows_of(&entry.body),
                totp,
                updated_at: entry.updated_at,
                confirm_on_use: matches!(&entry.body, EntryBody::Secret(s) if s.confirm_on_use),
            }),
            failed: None,
            delete_refused: false,
        }
    }

    /// The "Previous password" row with its line `line` (none: no row), where the password row
    /// is, right after it: after the username and the password, the first rows of a Login.
    fn with_previous(mut self, line: Option<String>) -> EntryDetail {
        if let (Some(line), Some(view)) = (line, self.view.as_mut()) {
            let at = view
                .rows
                .iter()
                .take_while(|r| r.field == "username" || r.field == "password")
                .count();
            view.rows.insert(
                at,
                FieldRow {
                    field: PREVIOUS_PASSWORD.into(),
                    label: PREVIOUS_LABEL.into(),
                    value: MASK.into(),
                    concealed: true,
                    copyable: true,
                    multiline: false,
                    file: false,
                    note: Some(line),
                },
            );
        }
        self
    }
}

/// The detail read of `entry` (design §8: the previous password is read with the item, off the
/// UI thread).
fn read_detail(core: &Core, vault: VaultId, entry: EntryId) -> Result<DetailRead> {
    let read = core.entry().get(vault, entry)?;
    let previous = match read.body {
        EntryBody::Login(_) => previous_line(core, vault, entry),
        _ => None,
    };
    Ok(DetailRead {
        entry: read,
        previous,
    })
}

/// The line of the "Previous password" row: "Changed " and the time text of the sync details
/// (`sync_time_text`, with the core clock and the local offset, as `read_sheet` has them). A
/// change time ahead of the clock (a record from a device whose clock is ahead) counts as now, so
/// that it is not "never". None when the Login has no previous password, or an empty one (a row
/// with no value is left out, as in `rows_of`). A failed read leaves the row out; the item itself
/// was read, so it shows.
fn previous_line(core: &Core, vault: VaultId, entry: EntryId) -> Option<String> {
    let previous = match core.entry().previous_password(vault, entry) {
        Ok(previous) => previous?,
        // A lock raced the read: the session's result is dropped anyway.
        Err(Error::Locked) => return None,
        Err(e) => {
            eprintln!("p2pass-desktop: could not read the previous password of an item: {e}");
            return None;
        }
    };
    if previous.password.is_empty() {
        return None;
    }
    let now = core.now_ms();
    let time = sync_time_text(
        Some(previous.changed_at_ms.min(now)),
        now,
        local_offset_secs,
    );
    Some(format!("Changed {time}"))
}

/// What a row of a kind is: its field, label and how it shows.
struct Spec {
    field: String,
    label: &'static str,
    concealed: bool,
    copyable: bool,
    multiline: bool,
}

fn spec(field: &str, label: &'static str) -> Spec {
    Spec {
        field: field.into(),
        label,
        concealed: false,
        copyable: true,
        multiline: false,
    }
}

impl Spec {
    fn concealed(self) -> Spec {
        Spec {
            concealed: true,
            ..self
        }
    }
    fn multiline(self) -> Spec {
        Spec {
            multiline: true,
            ..self
        }
    }
    fn no_copy(self) -> Spec {
        Spec {
            copyable: false,
            ..self
        }
    }
}

/// The one-time code row: its value is the current code (`DetailVm.totp`), not a stored text.
const TOTP_CODE: &str = "totp_code";
/// The public key of an SSH key.
const PUBLIC_KEY: &str = "public_key";

/// The rows of each kind, in order (a Secret's rows come from `secret::rows`).
fn specs(body: &EntryBody) -> Vec<Spec> {
    match body {
        EntryBody::Login(l) => {
            let mut out = vec![
                spec("username", "Username"),
                spec("password", "Password").concealed(),
            ];
            if l.totp_secret.as_ref().is_some_and(|s| !s.is_empty()) {
                out.push(spec(TOTP_CODE, "One-time code"));
                out.push(spec("totp", "One-time code secret").concealed().no_copy());
            }
            out.extend((0..l.urls.len()).map(|i| spec(&format!("url:{i}"), "Website")));
            out.push(spec("notes", "Notes").multiline());
            out
        }
        EntryBody::Card(_) => vec![
            spec("holder", "Cardholder"),
            spec("number", "Number").concealed(),
            spec("expiry", "Expiry"),
            spec("cvv", "Security code").concealed(),
            spec("notes", "Notes").multiline(),
        ],
        EntryBody::Identity(_) => vec![
            spec("name", "Name"),
            spec("company", "Company"),
            spec("address", "Address").multiline(),
            spec("phone", "Phone"),
            spec("email", "Email"),
            spec("notes", "Notes").multiline(),
        ],
        EntryBody::SshKey(_) => vec![
            spec(PUBLIC_KEY, "Public key").multiline(),
            spec("private_key", "Private key").concealed().multiline(),
            spec("comment", "Comment"),
            spec("confirm_on_use", "Confirm each use").no_copy(),
        ],
        EntryBody::Passkey(_) => vec![
            spec("rp_id", "Website"),
            spec("rp_name", "Name"),
            spec("user_name", "User name"),
            spec("created", "Created").no_copy(),
        ],
        EntryBody::Secret(_) | EntryBody::Folder(_) | EntryBody::VaultMeta(_) => Vec::new(),
    }
}

/// The detail rows of `body`; a row with no value is left out.
fn rows_of(body: &EntryBody) -> Vec<FieldRow> {
    if let EntryBody::Secret(s) = body {
        return secret::rows(s);
    }
    specs(body)
        .into_iter()
        .filter_map(|s| {
            let mut copyable = s.copyable;
            let value = if s.field == TOTP_CODE {
                // A secret that gives no code: nothing to copy.
                copyable &= field_value(body, TOTP_CODE, 0).is_some();
                String::new()
            } else {
                let value = field_value(body, &s.field, 0)?;
                if value.is_empty() {
                    return None;
                }
                if s.concealed {
                    MASK.to_owned()
                } else {
                    value.as_str().to_owned()
                }
            };
            Some(FieldRow {
                field: s.field,
                label: s.label.into(),
                value,
                concealed: s.concealed,
                copyable,
                multiline: s.multiline,
                file: false,
                note: None,
            })
        })
        .collect()
}

/// The text of `field` of `body` (`unix_s`: the time of a one-time code). A secret comes out
/// wiped on drop.
pub(super) fn field_value(body: &EntryBody, field: &str, unix_s: u64) -> Option<Zeroizing<String>> {
    let text = match (body, field) {
        (EntryBody::Login(l), "username") => l.username.clone(),
        (EntryBody::Login(l), "password") => l.password.clone(),
        (EntryBody::Login(l), "totp") => l.totp_secret.clone()?,
        (EntryBody::Login(l), TOTP_CODE) => code(l.totp_secret.as_deref()?, unix_s).ok()?.0,
        (EntryBody::Login(l), "notes") => l.notes.clone(),
        (EntryBody::Login(l), f) => {
            let i: usize = f.strip_prefix("url:")?.parse().ok()?;
            l.urls.get(i)?.clone()
        }
        (EntryBody::Card(c), "holder") => c.holder.clone(),
        (EntryBody::Card(c), "number") => c.number.clone(),
        (EntryBody::Card(c), "expiry") => c.expiry.clone(),
        (EntryBody::Card(c), "cvv") => c.cvv.clone(),
        (EntryBody::Card(c), "notes") => c.notes.clone(),
        (EntryBody::Identity(i), "name") => {
            join_parts(&[&i.first_name, &i.middle_name, &i.last_name], " ")
        }
        (EntryBody::Identity(i), "company") => i.company.clone(),
        (EntryBody::Identity(i), "address") => {
            let place = join_parts(&[&i.postal_code, &i.city], " ");
            join_parts(
                &[
                    &i.address_line1,
                    &i.address_line2,
                    &place,
                    &i.region,
                    &i.country,
                ],
                "\n",
            )
        }
        (EntryBody::Identity(i), "phone") => i.phone.clone(),
        (EntryBody::Identity(i), "email") => i.email.clone(),
        (EntryBody::Identity(i), "notes") => i.notes.clone(),
        (EntryBody::SshKey(k), PUBLIC_KEY) => k.public_key.clone(),
        (EntryBody::SshKey(k), "private_key") => k.private_key_pem.clone(),
        (EntryBody::SshKey(k), "comment") => k.comment.clone(),
        (EntryBody::SshKey(k), "confirm_on_use") => {
            if k.confirm_on_use { "Yes" } else { "No" }.to_owned()
        }
        (EntryBody::Passkey(p), "rp_id") => p.rp_id.clone(),
        (EntryBody::Passkey(p), "rp_name") => p.rp_name.clone(),
        (EntryBody::Passkey(p), "user_name") => p.user_name.clone(),
        // Unknown (0): no row.
        (EntryBody::Passkey(p), "created") if p.created_at > 0 => date_of(p.created_at),
        (EntryBody::Secret(s), f) => return secret::field_text(s, f),
        _ => return None,
    };
    Some(Zeroizing::new(text))
}

/// The non-empty `parts`, joined.
fn join_parts(parts: &[&String], separator: &str) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .map(|p| p.as_str())
        .collect::<Vec<_>>()
        .join(separator)
}

/// The UTC date of a time in unix milliseconds, as `YYYY-MM-DD` (the civil-from-days algorithm of
/// H. Hinnant). The passkey's `created_at` is in milliseconds, like every time of an entry (§4.3).
fn date_of(unix_ms: u64) -> String {
    let days = (unix_ms / 86_400_000) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The one-time code of `secret` at `unix_s`.
fn totp_at(secret: &str, unix_s: u64) -> TotpVm {
    match code(secret, unix_s) {
        Ok((code, seconds_left)) => TotpVm {
            code,
            seconds_left,
            valid: true,
        },
        Err(_) => TotpVm {
            code: String::new(),
            seconds_left: 0,
            valid: false,
        },
    }
}

impl<T: Transport> AppController<T> {
    // ---------------------------------------------------------------------- the detail

    /// The detail pane now (`unix_s`: the time of the one-time code). `None` while nothing is
    /// selected, while the first read runs, and while a form shows (R54).
    pub fn detail_vm(&self, unix_s: u64) -> Option<DetailVm> {
        // R54: no detail while a form shows instead of it.
        if self.ui.edit.is_some() {
            return None;
        }
        let detail = self.shown_detail()?;
        let summary = self.summary(detail.entry);
        let refused = detail.delete_refused.then(|| DELETE_REFUSED.to_owned());
        if detail.failed.is_some() {
            return Some(DetailVm {
                title: summary.map(|s| s.title.clone()).unwrap_or_default(),
                kind: summary.map_or(Kind::Login, |s| s.kind),
                rows: Vec::new(),
                folder_name: None,
                lost_version: None,
                totp: None,
                error: refused.or_else(|| Some(UNREADABLE.into())),
                can_edit: false,
                confirm_on_use: None,
                can_move: false,
                moving: self.is_moving(detail.vault, detail.entry),
            });
        }
        let view = detail.view.as_ref()?;
        Some(DetailVm {
            title: view.title.clone(),
            kind: view.kind,
            rows: view.rows.clone(),
            folder_name: self.folder_name(detail.vault, view.folder),
            lost_version: summary
                .is_some_and(|s| s.lost_version)
                .then(|| LOST_VERSION.to_owned()),
            totp: view.totp.as_ref().map(|s| totp_at(s, unix_s)),
            error: refused,
            can_edit: can_edit(view.kind),
            confirm_on_use: view.confirm_on_use.then(|| secret::CONFIRM_LINE.to_owned()),
            // R86: while a move runs, only its own item shows the button (disabled).
            can_move: self.can_move(detail.vault, view.kind)
                && (self.ui.moving.is_none() || self.is_moving(detail.vault, detail.entry)),
            moving: self.is_moving(detail.vault, detail.entry),
        })
    }

    /// The one-time code of the item shown, at `unix_s` (the window's 1 s timer); none while a
    /// form shows (R54).
    pub fn totp_vm(&self, unix_s: u64) -> Option<TotpVm> {
        if self.ui.edit.is_some() {
            return None;
        }
        let secret = self.shown_detail()?.view.as_ref()?.totp.as_ref()?;
        Some(totp_at(secret, unix_s))
    }

    /// A click on a list row: the item is selected and read. A new selection drops the revealed
    /// value and closes the edit form.
    pub fn select_entry(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId, entry: EntryId) {
        Self::guard(this).show_entry(vault, entry);
        Self::load_detail(this, rt);
    }

    pub(super) fn show_entry(&mut self, vault: VaultId, entry: EntryId) {
        if !self.is_current(vault, entry) {
            self.ui.deselect_entry();
            self.ui.selected_entry = Some(entry);
            self.ui.detail = Some(EntryDetail::loading(vault, entry));
        }
    }

    /// Reads the item of the detail again (`Followup::LoadDetail`, and `ReloadRows` of its
    /// vault), with the previous password of a Login (`read_detail`), on the blocking pool (R23).
    /// The newest read wins: an older one that ends later is dropped.
    pub(super) fn load_detail(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, vault, entry, token) = {
            let mut c = Self::guard(this);
            let Some(d) = c.ui.detail.as_ref() else {
                return;
            };
            let (vault, entry) = (d.vault, d.entry);
            c.detail_token += 1;
            (c.node.core().clone(), vault, entry, c.detail_token)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || read_detail(&core, vault, entry),
            |c| {
                c.entry_gets += 1;
                Vec::new()
            },
            move |c, result| {
                if c.detail_token != token {
                    return Vec::new();
                }
                c.apply_detail(vault, entry, result)
            },
        );
    }

    /// `entry().previous_password(vault, entry)` on the blocking pool (R23), for Show and Copy of
    /// the "Previous password" row: `apply` gets the password (none: the item has none now, or an
    /// empty one) in the same session only (R13). It counts as a read of the item
    /// (`EntryStats::gets`).
    pub(super) fn read_previous(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        vault: VaultId,
        entry: EntryId,
        apply: impl FnOnce(&mut Self, Result<Option<Zeroizing<String>>>) -> Vec<Followup>
        + Send
        + 'static,
    ) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let previous = core.entry().previous_password(vault, entry)?;
                Ok(previous.map(|p| p.password).filter(|p| !p.is_empty()))
            },
            |c| {
                c.entry_gets += 1;
                Vec::new()
            },
            apply,
        );
    }

    /// `entry().get(vault, entry)` on the blocking pool (R23); `apply` runs in the same session
    /// only (R13: a stale result, a secret in it too, is dropped).
    pub(super) fn read_entry(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        vault: VaultId,
        entry: EntryId,
        apply: impl FnOnce(&mut Self, Result<Entry>) -> Vec<Followup> + Send + 'static,
    ) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.entry().get(vault, entry),
            |c| {
                c.entry_gets += 1;
                Vec::new()
            },
            apply,
        );
    }

    /// The result of a read of the detail of `entry` (R11, see the module doc). Public so that a
    /// test can give it an error that a real store cannot make on demand.
    pub fn apply_detail(
        &mut self,
        vault: VaultId,
        entry: EntryId,
        result: Result<DetailRead>,
    ) -> Vec<Followup> {
        if !self.is_current(vault, entry) {
            return Vec::new();
        }
        // R81: the item moves to another vault, and core has written its tombstone; the move's
        // result decides what shows next.
        if self.is_moving(vault, entry) && matches!(result, Err(Error::NotFound)) {
            return Vec::new();
        }
        let failure = match result {
            Ok(read) => {
                let detail = self.ui.detail.as_mut().expect("the current detail");
                let changed = detail
                    .view
                    .as_ref()
                    .is_some_and(|v| v.updated_at != read.entry.updated_at);
                *detail = EntryDetail::of(vault, &read.entry).with_previous(read.previous);
                // The item changed (an edit here or elsewhere): the revealed value is old.
                if changed {
                    self.ui.revealed = None;
                }
                return Vec::new();
            }
            Err(Error::Locked) => return Vec::new(),
            Err(Error::NotFound) => Failure::NotFound,
            Err(e) => {
                eprintln!("p2pass-desktop: could not read an item: {e}");
                Failure::Other
            }
        };
        if failure == Failure::NotFound && self.summary(entry).is_none() {
            // Gone: deleted, maybe on another device.
            self.ui.deselect_entry();
            return Vec::new();
        }
        self.ui.revealed = None;
        let detail = self.ui.detail.as_mut().expect("the current detail");
        detail.view = None;
        detail.failed = Some(failure);
        match failure {
            Failure::NotFound if self.ui.query.is_empty() => vec![Followup::LoadList],
            Failure::NotFound => vec![Followup::Search],
            Failure::Other => Vec::new(),
        }
    }

    /// After a list or search result: an item whose read said `NotFound` and that the list no
    /// longer shows is gone; the selection goes.
    pub(super) fn drop_gone_detail(&mut self) {
        let gone = self.shown_detail().is_some_and(|d| {
            d.failed == Some(Failure::NotFound) && self.summary(d.entry).is_none()
        });
        if gone {
            self.ui.deselect_entry();
        }
    }

    /// A read for a reveal, a copy or an edit failed. `NotFound`: the detail's own read decides
    /// (R11). Another error: the toast.
    pub(super) fn read_failed(&mut self, e: Error) -> Vec<Followup> {
        match e {
            Error::Locked => Vec::new(),
            Error::NotFound => vec![Followup::LoadDetail],
            _ => {
                self.ui.toast = Some(UNREADABLE.into());
                Vec::new()
            }
        }
    }

    /// "Show" on a concealed row (§8): the item is read again and the value goes to
    /// `UiState.revealed`, the one revealed value (it replaces another). The previous password
    /// is read again with `read_previous`.
    pub fn reveal(this: &Arc<Mutex<Self>>, rt: &RtHandle, field: &str) {
        let (target, generation) = {
            let c = Self::guard(this);
            (c.row_target(field, |r| r.concealed), c.ui.action_generation)
        };
        let Some((vault, entry)) = target else {
            return;
        };
        if field == PREVIOUS_PASSWORD {
            Self::read_previous(this, rt, vault, entry, move |c, value| {
                c.apply_revealed(generation, vault, entry, PREVIOUS_PASSWORD, value)
            });
            return;
        }
        let field = field.to_owned();
        Self::read_entry(this, rt, vault, entry, move |c, result| {
            c.apply_reveal(generation, vault, entry, &field, result)
        });
    }

    /// The result of a Show's read, started with action generation `generation` (R53). Public so
    /// that a test can give it a late result.
    pub fn apply_reveal(
        &mut self,
        generation: u64,
        vault: VaultId,
        entry: EntryId,
        field: &str,
        result: Result<Entry>,
    ) -> Vec<Followup> {
        let value = result.map(|read| field_value(&read.body, field, unix_now()));
        self.apply_revealed(generation, vault, entry, field, value)
    }

    /// The value that a Show of row `field` read (none: the item has no such value now): it goes
    /// to `UiState.revealed` only for a current result (R53, R13).
    fn apply_revealed(
        &mut self,
        generation: u64,
        vault: VaultId,
        entry: EntryId,
        field: &str,
        value: Result<Option<Zeroizing<String>>>,
    ) -> Vec<Followup> {
        if !self.action_is_current(generation, vault, entry) {
            return Vec::new();
        }
        match value {
            Ok(Some(value)) => {
                self.ui.revealed = Some((entry, field.to_owned(), value));
                Vec::new()
            }
            Ok(None) => Vec::new(),
            Err(e) => self.read_failed(e),
        }
    }

    /// A Show or a Copy started with action generation `generation` for `entry` of `vault` may
    /// still apply: no Hide and no new selection came since (R53), and the item still shows.
    pub(super) fn action_is_current(
        &self,
        generation: u64,
        vault: VaultId,
        entry: EntryId,
    ) -> bool {
        generation == self.ui.action_generation && self.is_current(vault, entry)
    }

    /// "Hide": the revealed value goes (wiped on drop).
    pub fn hide(&mut self) {
        self.ui.action_generation += 1;
        self.ui.revealed = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_api::{Card, Login};

    #[test]
    fn dates_of_unix_milliseconds() {
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(1_700_000_000_000), "2023-11-14");
        assert_eq!(date_of(951_782_400_000), "2000-02-29");
        assert_eq!(date_of(4_102_444_800_000), "2100-01-01");
    }

    #[test]
    fn concealed_rows_are_masked_and_empty_rows_left_out() {
        let body = EntryBody::Card(Card {
            title: "Visa".into(),
            holder: String::new(),
            number: "4111111111111111".into(),
            expiry: "12/30".into(),
            cvv: "123".into(),
            notes: String::new(),
        });
        let rows = rows_of(&body);
        let shown: Vec<(&str, &str, bool)> = rows
            .iter()
            .map(|r| (r.field.as_str(), r.value.as_str(), r.concealed))
            .collect();
        assert_eq!(
            shown,
            [
                ("number", MASK, true),
                ("expiry", "12/30", false),
                ("cvv", MASK, true)
            ]
        );
        assert!(
            !format!("{rows:?}").contains("12/30"),
            "Debug leaves values out"
        );
    }

    #[test]
    fn one_time_code_copies_only_from_a_valid_secret() {
        let login = |secret: &str| {
            EntryBody::Login(Login {
                title: "Bank".into(),
                username: String::new(),
                password: String::new(),
                urls: Vec::new(),
                totp_secret: Some(secret.into()),
                notes: String::new(),
            })
        };
        let code_row = |body: &EntryBody| {
            rows_of(body)
                .into_iter()
                .find(|r| r.field == TOTP_CODE)
                .expect("a code row")
        };
        assert!(code_row(&login("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")).copyable);
        assert!(!code_row(&login("not base32 !")).copyable);
    }
}
