//! The detail pane and the edit forms (Task 6; spec §7, §8): Login, SshKey, Card, Identity and
//! Passkey; the password generator; Copy and its clipboard clear; the one-time code. The Secret
//! kind (Task 7) has its rows, its form and its files in `secret.rs`; this module calls into it.
//!
//! Reads (R13, R23, R49). Every read of an item is `entry().get` on the blocking pool
//! (`dispatch_blocking_finally`), applied only in the session it started in and only while the
//! item is still the selected one: the detail (on a selection, and when the entries of its vault
//! change), a reveal, a copy and the fill of an edit form. A concealed value is never part of the
//! detail (§7): each reveal reads the item again and keeps the value only in `UiState.revealed`;
//! each copy reads it again too. The detail keeps the one-time code secret while the item shows:
//! the code changes every second.
//!
//! `get` errors (R11). `NotFound` for an item that the list still shows (no usable record):
//! "This item could not be read on this device." and the list reloads; for an item that the list
//! no longer shows (deleted elsewhere): the selection goes. `Schema`, `Storage` and the other
//! errors: the same text. `Locked`: nothing (its `Locked` event shows the lock screen).
//!
//! Copy (SQ15, R17, R49). In the completion of the read, on the UI thread, the value goes to the
//! clipboard and the copy gets a number (`clipboard_copies`). Its clear timer
//! (`Followup::ClipboardTimer`) is a plain `spawn_ui`, not epoch-guarded, so no new session
//! cancels it. When it fires it clears the clipboard only if no newer copy came and the clipboard
//! still holds the copied text; `new_session()` clears at once, with no number check, under the
//! same content condition. The controller keeps a keyed digest of the copied text, not the text.
//!
//! Saves. The fields of an open form live in the window while the user types; Save hands them
//! over (`save_edit`). The title limit (512 bytes, §4.3) is checked before any core call. A new
//! item is `Entry::new(body)` in the form's folder; an edit reads the item again and replaces its
//! body (a passkey: only `rp_name` and `user_name`, SQ12), so the id, the folder and `created_at`
//! stay as stored. A delete asks first (R12: it syncs to every device, and v1 has no restore).

use std::fmt;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::folders::folder_label;
use super::secret::{self, SecretForm};
use super::{
    AppController, CardForm, ConfirmAction, EditForm, Followup, IdentityForm, KindForm, LoginForm,
    Modal, PasskeyForm, SshKeyForm,
};
use crate::core_api::{
    Card, Core, Entry, EntryBody, EntryId, EntrySummary, Error, FolderFilter, Identity, Kind,
    Login, Mode, NAME_LIMIT, Result, SshKey, Transport, VaultId, code, generate,
};
use crate::platform::clipboard::Clipboard;
use crate::runtime::RtHandle;

/// The kinds of the new-item menu. No passkey: a browser makes those (SQ12, phase 2).
pub const NEW_ITEM_KINDS: [Kind; 5] = [
    Kind::Login,
    Kind::Card,
    Kind::Identity,
    Kind::SshKey,
    Kind::Secret,
];

/// A concealed value in the detail: always six dots, so the length does not show.
pub(super) const MASK: &str = "••••••";
const UNREADABLE: &str = "This item could not be read on this device.";
const LOST_VERSION: &str = "Another version of this item was saved on another device at the same \
                            time. It is stored but not shown.";
const OWN_FORK: &str =
    "Changes saved on this Mac do not sync while its device identity is in use on two computers.";
pub(super) const BEHIND: &str = "Catching up with your other devices — try again in a moment.";
/// R57: the item of an edit form changed, or was deleted, after the form was filled.
const CHANGED: &str = "This item changed on another device. Cancel, then edit it again.";
pub(super) const DELETED: &str = "This item was deleted on another device.";
/// R68: core refused the delete of an item that the list still holds.
const DELETE_REFUSED: &str = "This item could not be deleted on this device.";

/// One row of the detail. `field` names it for reveal and copy; `value` is what shows: "••••••"
/// for a concealed value. `file`: a Secret's bytes value, with "Save to file" (its `value` is the
/// size, R65). The `Debug` output leaves the value out.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldRow {
    pub field: String,
    pub label: String,
    pub value: String,
    pub concealed: bool,
    pub copyable: bool,
    pub multiline: bool,
    pub file: bool,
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

/// The front dialog when it asks to confirm an action: its title, its text and the button that
/// confirms.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfirmVm {
    pub title: String,
    pub text: String,
    pub confirm: String,
}

/// What the item actions have done so far (tests settle on it, R41): clipboard writes, clear
/// timers that have run, and reads and saves of an item that have ended (in any session). Task 7:
/// the measures of a Secret form started, and its file loads and saves ended.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct EntryStats {
    pub copies: u64,
    pub clear_timers: u64,
    pub gets: u64,
    pub saves: u64,
    pub measures: u64,
    pub files: u64,
}

/// The choices of the generator panel (SQ14): characters (length 4 to 128, the four sets) or a
/// passphrase (3 to 20 words, separator, capitals). Core checks the ranges.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GeneratorOptions {
    pub passphrase: bool,
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
}

impl Default for GeneratorOptions {
    /// 20 characters of every set; a passphrase of 5 words joined by "-".
    fn default() -> Self {
        GeneratorOptions {
            passphrase: false,
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            words: 5,
            separator: "-".into(),
            capitalize: false,
        }
    }
}

impl GeneratorOptions {
    /// The core mode of these choices.
    pub fn mode(&self) -> Mode {
        if self.passphrase {
            Mode::Passphrase {
                words: self.words,
                separator: self.separator.clone(),
                capitalize: self.capitalize,
            }
        } else {
            Mode::Chars {
                length: self.length,
                lower: self.lower,
                upper: self.upper,
                digits: self.digits,
                symbols: self.symbols,
            }
        }
    }
}

/// The open generator panel: the choices and what core made of them, or why it refused. No
/// `Debug`: `value` is a password.
pub struct GeneratorState {
    pub options: GeneratorOptions,
    pub value: Option<Zeroizing<String>>,
    pub error: Option<String>,
}

impl GeneratorState {
    fn run(&mut self) {
        match generate(&self.options.mode()) {
            Ok(value) => {
                self.value = Some(value);
                self.error = None;
            }
            Err(e) => {
                self.value = None;
                self.error = Some(generator_error(&e));
            }
        }
    }
}

/// The item of the detail pane: what its last read gave, without the concealed values. No
/// `Debug`: it holds the one-time code secret.
pub struct EntryDetail {
    pub vault: VaultId,
    pub entry: EntryId,
    /// `None` until the first read ends, and after a failed read.
    view: Option<View>,
    failed: Option<Failure>,
    /// R68: core refused to delete the item; the pane says so instead of its other message.
    delete_refused: bool,
}

struct View {
    kind: Kind,
    title: String,
    folder: Option<EntryId>,
    rows: Vec<FieldRow>,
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

/// R55: the tries of a clipboard clear whose read or clear fails (the first, and 2 retries).
const CLEAR_TRIES: u32 = 3;

/// The one-time code row: its value is the current code (`DetailVm.totp`), not a stored text.
const TOTP_CODE: &str = "totp_code";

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
            spec("public_key", "Public key").multiline(),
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
            })
        })
        .collect()
}

/// The text of `field` of `body` (`unix_s`: the time of a one-time code). A secret comes out
/// wiped on drop.
fn field_value(body: &EntryBody, field: &str, unix_s: u64) -> Option<Zeroizing<String>> {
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
        (EntryBody::SshKey(k), "public_key") => k.public_key.clone(),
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

/// The time now in unix seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn can_edit(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Login | Kind::SshKey | Kind::Card | Kind::Identity | Kind::Passkey | Kind::Secret
    )
}

/// The message for a title that core would refuse (over 512 bytes), if any.
fn title_error(title: &str) -> Option<String> {
    (title.len() > NAME_LIMIT).then(|| {
        format!(
            "This title is too long ({} of {NAME_LIMIT} bytes).",
            title.len()
        )
    })
}

/// Why a save wrote nothing.
enum SaveFailure {
    Core(Error),
    /// R57: the item is gone (deleted, maybe on another device).
    Deleted,
    /// R57: the stored item is newer than the one that filled the form.
    Changed,
}

impl From<Error> for SaveFailure {
    fn from(e: Error) -> Self {
        SaveFailure::Core(e)
    }
}

/// The message of a form whose save failed ("Core and net-iroh API as built", R57).
fn save_error(failure: &SaveFailure) -> String {
    match failure {
        SaveFailure::Core(Error::NotFound) | SaveFailure::Deleted => DELETED.into(),
        SaveFailure::Changed => CHANGED.into(),
        SaveFailure::Core(e) => write_error(e, "Could not save the item"),
    }
}

/// The one mapping of a write that core refused to a text ("Core and net-iroh API as built",
/// R85): the global texts of `TooLarge` and `OwnHistoryBehind`, else `what` and "Try again.".
/// No core reason reaches the window (its text is for diagnosis: it goes to stderr).
pub(super) fn write_error(e: &Error, what: &str) -> String {
    match e {
        Error::TooLarge { size, limit } => too_large(*size, *limit),
        Error::OwnHistoryBehind => BEHIND.into(),
        e => {
            eprintln!("p2pass-desktop: {what}: {e}");
            format!("{what}. Try again.")
        }
    }
}

/// Core's reason, as a sentence: "Select at least one character set."
fn generator_error(e: &Error) -> String {
    match e {
        Error::Schema(reason) => {
            let mut chars = reason.chars();
            match chars.next() {
                Some(first) => format!("{}{}.", first.to_uppercase(), chars.as_str()),
                None => "The generator refused these choices.".into(),
            }
        }
        e => e.to_string(),
    }
}

/// The message of an item over the record limit: core's `TooLarge`, and the size meter of a
/// Secret form (R64).
pub(super) fn too_large(size: usize, limit: usize) -> String {
    format!(
        "This item is too large ({} of {} bytes).",
        grouped(size),
        grouped(limit)
    )
}

/// `65536` as "65,536".
pub(super) fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn delete_text(title: &str) -> String {
    let item = if title.is_empty() {
        "this item".to_owned()
    } else {
        format!("“{title}”")
    };
    format!(
        "Delete {item}? It is deleted on every device that has this vault, and it cannot be \
         restored."
    )
}

/// What a save writes: a whole body (a new item, or an edit), or the two names of a passkey.
enum Change {
    Body(Box<EntryBody>),
    Passkey { rp_name: String, user_name: String },
}

/// One URL per line: trimmed, empty lines dropped.
fn urls_of(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_owned)
        .collect()
}

impl KindForm {
    pub fn kind(&self) -> Kind {
        match self {
            KindForm::Login(_) => Kind::Login,
            KindForm::SshKey(_) => Kind::SshKey,
            KindForm::Card(_) => Kind::Card,
            KindForm::Identity(_) => Kind::Identity,
            KindForm::Passkey(_) => Kind::Passkey,
            KindForm::Secret(_) => Kind::Secret,
        }
    }

    fn title(&self) -> Option<&str> {
        match self {
            KindForm::Login(f) => Some(&f.title),
            KindForm::SshKey(f) => Some(&f.title),
            KindForm::Card(f) => Some(&f.title),
            KindForm::Identity(f) => Some(&f.title),
            KindForm::Secret(f) => Some(&f.title),
            KindForm::Passkey(_) => None,
        }
    }

    /// The empty form of a new item of `kind`.
    fn new_of(kind: Kind) -> Option<KindForm> {
        Some(match kind {
            Kind::Login => KindForm::Login(LoginForm::default()),
            Kind::Card => KindForm::Card(CardForm::default()),
            Kind::Identity => KindForm::Identity(IdentityForm::default()),
            Kind::SshKey => KindForm::SshKey(SshKeyForm::default()),
            Kind::Secret => KindForm::Secret(SecretForm::default()),
            _ => return None,
        })
    }

    /// The edit form of a stored body.
    fn of(body: &EntryBody) -> Option<KindForm> {
        let secret = |s: &String| Zeroizing::new(s.clone());
        Some(match body {
            EntryBody::Login(l) => KindForm::Login(LoginForm {
                title: l.title.clone(),
                username: l.username.clone(),
                password: secret(&l.password),
                urls: l.urls.join("\n"),
                totp_secret: Zeroizing::new(l.totp_secret.clone().unwrap_or_default()),
                notes: l.notes.clone(),
            }),
            EntryBody::SshKey(k) => KindForm::SshKey(SshKeyForm {
                title: k.title.clone(),
                private_key_pem: secret(&k.private_key_pem),
                public_key: k.public_key.clone(),
                comment: k.comment.clone(),
                confirm_on_use: k.confirm_on_use,
            }),
            EntryBody::Card(c) => KindForm::Card(CardForm {
                title: c.title.clone(),
                holder: c.holder.clone(),
                number: secret(&c.number),
                expiry: c.expiry.clone(),
                cvv: secret(&c.cvv),
                notes: c.notes.clone(),
            }),
            EntryBody::Identity(i) => KindForm::Identity(IdentityForm {
                title: i.title.clone(),
                first_name: i.first_name.clone(),
                middle_name: i.middle_name.clone(),
                last_name: i.last_name.clone(),
                company: i.company.clone(),
                address_line1: i.address_line1.clone(),
                address_line2: i.address_line2.clone(),
                city: i.city.clone(),
                region: i.region.clone(),
                postal_code: i.postal_code.clone(),
                country: i.country.clone(),
                phone: i.phone.clone(),
                email: i.email.clone(),
                notes: i.notes.clone(),
            }),
            EntryBody::Passkey(p) => KindForm::Passkey(PasskeyForm {
                rp_name: p.rp_name.clone(),
                user_name: p.user_name.clone(),
            }),
            EntryBody::Secret(s) => KindForm::Secret(SecretForm::of(s)),
            EntryBody::Folder(_) | EntryBody::VaultMeta(_) => return None,
        })
    }

    /// What a save of this form writes. The core bodies zeroize on drop.
    fn change(&self) -> Option<Change> {
        let plain = |s: &Zeroizing<String>| s.as_str().to_owned();
        Some(Change::Body(Box::new(match self {
            KindForm::Login(f) => EntryBody::Login(Login {
                title: f.title.clone(),
                username: f.username.clone(),
                password: plain(&f.password),
                urls: urls_of(&f.urls),
                totp_secret: (!f.totp_secret.is_empty()).then(|| plain(&f.totp_secret)),
                notes: f.notes.clone(),
            }),
            KindForm::SshKey(f) => EntryBody::SshKey(SshKey {
                title: f.title.clone(),
                private_key_pem: plain(&f.private_key_pem),
                public_key: f.public_key.clone(),
                comment: f.comment.clone(),
                confirm_on_use: f.confirm_on_use,
            }),
            KindForm::Card(f) => EntryBody::Card(Card {
                title: f.title.clone(),
                holder: f.holder.clone(),
                number: plain(&f.number),
                expiry: f.expiry.clone(),
                cvv: plain(&f.cvv),
                notes: f.notes.clone(),
            }),
            KindForm::Identity(f) => EntryBody::Identity(Identity {
                title: f.title.clone(),
                first_name: f.first_name.clone(),
                middle_name: f.middle_name.clone(),
                last_name: f.last_name.clone(),
                company: f.company.clone(),
                address_line1: f.address_line1.clone(),
                address_line2: f.address_line2.clone(),
                city: f.city.clone(),
                region: f.region.clone(),
                postal_code: f.postal_code.clone(),
                country: f.country.clone(),
                phone: f.phone.clone(),
                email: f.email.clone(),
                notes: f.notes.clone(),
            }),
            KindForm::Passkey(f) => {
                return Some(Change::Passkey {
                    rp_name: f.rp_name.clone(),
                    user_name: f.user_name.clone(),
                });
            }
            KindForm::Secret(f) => f.body(),
        })))
    }
}

/// The save of a form, on the blocking pool: a new item, or the stored item read again with
/// the form's fields. R57: an edit refuses when the item is gone, or when it is not the version
/// that filled the form (`filled_from`): a replace would silently revert a newer edit. No
/// field-level merge.
///
/// R70 (Task 8): a new item goes into `folder`; an edit writes `folder` only when the user
/// `picked` it in the form's Folder picker, else it keeps the folder id as stored (also one that
/// the picker could not show).
fn write(
    core: &Core,
    vault: VaultId,
    target: Option<EntryId>,
    (folder, picked): (Option<EntryId>, bool),
    filled_from: Option<u64>,
    change: Change,
) -> std::result::Result<EntryId, SaveFailure> {
    let entry = match (target, change) {
        (None, Change::Body(body)) => Entry {
            folder,
            ..Entry::new(*body)
        },
        (None, Change::Passkey { .. }) => {
            return Err(Error::Schema("a passkey cannot be made here".into()).into());
        }
        // The id, the folder (unless the picker changed it, R70) and `created_at` stay.
        (Some(id), change) => {
            let mut entry = match core.entry().get(vault, id) {
                Ok(entry) if !entry.deleted => entry,
                Ok(_) | Err(Error::NotFound) => return Err(SaveFailure::Deleted),
                Err(e) => return Err(e.into()),
            };
            if filled_from.is_some_and(|at| at != entry.updated_at) {
                return Err(SaveFailure::Changed);
            }
            match (change, &mut entry.body) {
                (Change::Passkey { rp_name, user_name }, EntryBody::Passkey(p)) => {
                    p.rp_name = rp_name;
                    p.user_name = user_name;
                }
                (Change::Body(body), stored) if body.kind() == stored.kind() => *stored = *body,
                _ => return Err(SaveFailure::Changed),
            }
            if picked {
                entry.folder = folder;
            }
            entry
        }
    };
    Ok(core.entry().save(vault, &entry)?)
}

impl<T: Transport> AppController<T> {
    /// Tests only: a memory clipboard (the app keeps arboard).
    pub fn set_clipboard(&mut self, clipboard: Clipboard) {
        self.clipboard = clipboard;
    }

    /// What the item actions have done so far ([`EntryStats`]).
    pub fn entry_stats(&self) -> EntryStats {
        EntryStats {
            copies: self.clipboard_copies,
            clear_timers: self.clear_timers,
            gets: self.entry_gets,
            saves: self.entry_saves,
            measures: self.secret.measures,
            files: self.secret.files,
        }
    }

    // ---------------------------------------------------------------------- the detail

    /// The detail of the selected item, if its detail is the current one.
    fn shown_detail(&self) -> Option<&EntryDetail> {
        self.ui
            .detail
            .as_ref()
            .filter(|d| self.ui.selected_entry == Some(d.entry))
    }

    pub(super) fn is_current(&self, vault: VaultId, entry: EntryId) -> bool {
        self.shown_detail()
            .is_some_and(|d| d.vault == vault && d.entry == entry)
    }

    /// The rows the list shows now: the search results, or the list of the selection.
    fn shown_rows(&self) -> &[EntrySummary] {
        if self.ui.query.is_empty() {
            &self.ui.rows
        } else {
            &self.ui.results
        }
    }

    /// The list row of `entry`, if the list shows it.
    fn summary(&self, entry: EntryId) -> Option<&EntrySummary> {
        self.shown_rows().iter().find(|s| s.id == entry)
    }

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

    /// The name of `folder` in `vault`; none for an id that is not a folder there (ADR 0022: the
    /// item shows under "No folder").
    fn folder_name(&self, vault: VaultId, folder: Option<EntryId>) -> Option<String> {
        let folder = folder?;
        let view = self.ui.vaults.iter().find(|v| v.summary.id == vault)?;
        let found = view.folders.iter().find(|f| f.id == folder)?;
        Some(folder_label(&found.name))
    }

    /// The item of the detail once its read has ended: its vault, id, kind and title (Task 8).
    pub(super) fn shown_item(&self) -> Option<(VaultId, EntryId, Kind, &str)> {
        let detail = self.shown_detail()?;
        let view = detail.view.as_ref()?;
        Some((detail.vault, detail.entry, view.kind, &view.title))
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
    /// vault). The newest read wins: an older one that ends later is dropped.
    pub(super) fn load_detail(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (vault, entry, token) = {
            let mut c = Self::guard(this);
            let Some(d) = c.ui.detail.as_ref() else {
                return;
            };
            let (vault, entry) = (d.vault, d.entry);
            c.detail_token += 1;
            (vault, entry, c.detail_token)
        };
        Self::read_entry(this, rt, vault, entry, move |c, result| {
            if c.detail_token != token {
                return Vec::new();
            }
            c.apply_detail(vault, entry, result)
        });
    }

    /// `entry().get(vault, entry)` on the blocking pool (R23); `apply` runs in the same session
    /// only (R13: a stale result, a secret in it too, is dropped).
    fn read_entry(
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
        result: Result<Entry>,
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
                    .is_some_and(|v| v.updated_at != read.updated_at);
                *detail = EntryDetail::of(vault, &read);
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

    /// The item and vault of the detail, if it has a row `field` that `fits`.
    pub(super) fn row_target(
        &self,
        field: &str,
        fits: impl Fn(&FieldRow) -> bool,
    ) -> Option<(VaultId, EntryId)> {
        let detail = self.shown_detail()?;
        let view = detail.view.as_ref()?;
        view.rows
            .iter()
            .any(|r| r.field == field && fits(r))
            .then_some((detail.vault, detail.entry))
    }

    // ------------------------------------------------------------- reveal, hide, copy

    /// "Show" on a concealed row (§8): the item is read again and the value goes to
    /// `UiState.revealed`, the one revealed value (it replaces another).
    pub fn reveal(this: &Arc<Mutex<Self>>, rt: &RtHandle, field: &str) {
        let (target, generation) = {
            let c = Self::guard(this);
            (c.row_target(field, |r| r.concealed), c.ui.action_generation)
        };
        let Some((vault, entry)) = target else {
            return;
        };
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
        if generation != self.ui.action_generation || !self.is_current(vault, entry) {
            return Vec::new();
        }
        match result {
            Ok(read) => {
                if let Some(value) = field_value(&read.body, field, unix_now()) {
                    self.ui.revealed = Some((entry, field.to_owned(), value));
                }
                Vec::new()
            }
            Err(e) => self.read_failed(e),
        }
    }

    /// "Hide": the revealed value goes (wiped on drop).
    pub fn hide(&mut self) {
        self.ui.action_generation += 1;
        self.ui.revealed = None;
    }

    /// "Copy" on a row: the item is read again; in the completion the value goes to the
    /// clipboard, and its clear timer starts (SQ15, R17).
    pub fn copy(this: &Arc<Mutex<Self>>, rt: &RtHandle, field: &str) {
        let (target, generation) = {
            let c = Self::guard(this);
            (c.row_target(field, |r| r.copyable), c.ui.action_generation)
        };
        let Some((vault, entry)) = target else {
            return;
        };
        let field = field.to_owned();
        Self::read_entry(this, rt, vault, entry, move |c, result| {
            c.apply_copy(generation, vault, entry, &field, result)
        });
    }

    /// The result of a Copy's read, started with action generation `generation` (R53): the
    /// clipboard write only for a current result. Public so that a test can give it a late
    /// result.
    pub fn apply_copy(
        &mut self,
        generation: u64,
        vault: VaultId,
        entry: EntryId,
        field: &str,
        result: Result<Entry>,
    ) -> Vec<Followup> {
        if generation != self.ui.action_generation || !self.is_current(vault, entry) {
            return Vec::new();
        }
        match result {
            Ok(read) => match field_value(&read.body, field, unix_now()) {
                Some(value) => self.write_clipboard(&value),
                None => Vec::new(),
            },
            Err(e) => self.read_failed(e),
        }
    }

    /// On the UI thread: the clipboard write, its number, and the followup of its timer.
    fn write_clipboard(&mut self, value: &str) -> Vec<Followup> {
        if let Err(e) = self.clipboard.set_text(value) {
            self.ui.toast = Some(format!("Could not copy: {e}"));
            return Vec::new();
        }
        self.clipboard_copies += 1;
        self.copied = Some(self.clipboard_key.hash_one(value));
        vec![Followup::ClipboardTimer {
            copy: self.clipboard_copies,
        }]
    }

    /// Clears the clipboard if it still holds the last copy: with `Some(n)` (the timer of copy
    /// `n`) only while no newer copy came; with `None` (a new session, R17; quit) at once. A
    /// clipboard that changed since the copy stays as it is, and is then not p2pass's any more.
    ///
    /// One `copied` slot is enough: each copy replaces it, and a timer passes the number check
    /// only while its copy is the newest, so the slot then belongs to that copy.
    ///
    /// R55: the copy stays tracked until a clear succeeds or the content is known to differ. A
    /// read or a clear that fails is logged (no content) and returns false; the caller may try
    /// again.
    pub(super) fn clear_clipboard_if_unchanged(&mut self, copy: Option<u64>) -> bool {
        if copy.is_some_and(|n| n != self.clipboard_copies) {
            return true;
        }
        let Some(digest) = self.copied else {
            return true;
        };
        let ours = match self.clipboard.text() {
            Ok(text) => text.is_some_and(|t| self.clipboard_key.hash_one(t.as_str()) == digest),
            Err(e) => {
                eprintln!("p2pass-desktop: could not read the clipboard: {e}");
                return false;
            }
        };
        if ours && let Err(e) = self.clipboard.clear() {
            eprintln!("p2pass-desktop: could not clear the clipboard: {e}");
            return false;
        }
        self.copied = None;
        true
    }

    /// R56: the app quits. The copy still on the clipboard is cleared (one try, the same
    /// unchanged-only rule as a lock: a clipboard that changed since the copy stays). Both quit
    /// paths of `main` call it before the runtime stops.
    pub fn prepare_quit(&mut self) {
        self.clear_clipboard_if_unchanged(None);
    }

    /// The clear timer of copy `copy` (R17): `spawn_ui` itself, not the epoch-guarded
    /// `dispatch`, so a new session does not cancel it. The sleep is built inside the async
    /// block, on a runtime worker (`tokio::time::sleep` panics outside the runtime). Its `done`
    /// holds the controller, so the clear runs whatever happens to the window meanwhile; it ends
    /// only with the runtime (the app quits).
    pub(super) fn clipboard_timer(this: &Arc<Mutex<Self>>, rt: &RtHandle, copy: u64) {
        let after = Self::guard(this).timing.clipboard_clear_after;
        Self::clipboard_try(this, rt, copy, 1, after);
    }

    /// Try `attempt` of the clear of copy `copy`, after `after`. A failed read or clear (R55)
    /// tries again after `Timing::clipboard_retry`, up to `CLEAR_TRIES` tries in all.
    fn clipboard_try(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        copy: u64,
        attempt: u32,
        after: Duration,
    ) {
        let ctl = Arc::clone(this);
        let again = rt.clone();
        rt.spawn_ui(async move { tokio::time::sleep(after).await }, move |()| {
            let retry = {
                let mut c = Self::guard(&ctl);
                let failed = !c.clear_clipboard_if_unchanged(Some(copy));
                c.clear_timers += 1;
                (failed && attempt < CLEAR_TRIES).then_some(c.timing.clipboard_retry)
            };
            if let Some(after) = retry {
                Self::clipboard_try(&ctl, &again, copy, attempt + 1, after);
            }
        });
    }

    // ------------------------------------------------------------- new, edit, save

    /// "New item" → `kind`: an empty form for the selected vault, in the selected folder. No
    /// passkey (SQ12). A Secret form gets its first measure (R63).
    pub fn new_entry(&mut self, kind: Kind) -> Vec<Followup> {
        if !NEW_ITEM_KINDS.contains(&kind) {
            return Vec::new();
        }
        let (Some(vault), Some(form)) = (self.ui.selected_vault, KindForm::new_of(kind)) else {
            return Vec::new();
        };
        let folder = match self.ui.selected_folder {
            FolderFilter::Folder(f) if self.ui.query.is_empty() => Some(f),
            _ => None,
        };
        self.open_form(vault, None, folder, form);
        self.measure_followup()
    }

    /// The first measure of a Secret form that has just opened (R63); nothing for another kind.
    fn measure_followup(&self) -> Vec<Followup> {
        match self.ui.edit.as_ref().map(|f| &f.kind) {
            Some(KindForm::Secret(_)) => vec![Followup::MeasureSecret],
            _ => Vec::new(),
        }
    }

    /// The form shows instead of the detail: the revealed value goes (§7).
    /// R54 (§7: the UI keeps a secret only while it shows it): the form shows instead of the
    /// detail, so the detail goes, with its one-time code secret and the revealed value, and a
    /// read of it that still runs is dropped (`detail_token`). Cancel shows it again.
    fn open_form(
        &mut self,
        vault: VaultId,
        entry: Option<EntryId>,
        folder: Option<EntryId>,
        kind: KindForm,
    ) -> &mut EditForm {
        self.form_generation += 1;
        let mut form = EditForm::new(vault, entry, folder, kind);
        form.generation = self.form_generation;
        // R67: a form that replaces a form keeps that form's item (no detail shows behind a form).
        form.shown_before = match &self.ui.edit {
            Some(open) => open.shown_before,
            None => self.shown_detail().map(|d| (d.vault, d.entry)),
        };
        self.ui.action_generation += 1;
        self.ui.revealed = None;
        self.ui.detail = None;
        self.detail_token += 1;
        self.ui.edit.insert(form)
    }

    /// "Edit": the item is read again and its form opens with the stored fields.
    pub fn edit_entry(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (target, generation) = {
            let c = Self::guard(this);
            // R81: not while the item moves to another vault.
            let target = c
                .shown_detail()
                .filter(|d| d.view.as_ref().is_some_and(|v| can_edit(v.kind)))
                .filter(|d| !c.is_moving(d.vault, d.entry))
                .map(|d| (d.vault, d.entry));
            (target, c.ui.action_generation)
        };
        let Some((vault, entry)) = target else {
            return;
        };
        Self::read_entry(this, rt, vault, entry, move |c, result| {
            c.apply_edit(generation, vault, entry, result)
        });
    }

    /// The result of an Edit's read, started with action generation `generation` (R53): the form
    /// opens only for a current result. Public so that a test can give it a late result.
    pub fn apply_edit(
        &mut self,
        generation: u64,
        vault: VaultId,
        entry: EntryId,
        result: Result<Entry>,
    ) -> Vec<Followup> {
        if generation != self.ui.action_generation || !self.is_current(vault, entry) {
            return Vec::new();
        }
        match result {
            Ok(read) => {
                if let Some(form) = KindForm::of(&read.body) {
                    let site = match &read.body {
                        EntryBody::Passkey(p) => Some(p.rp_id.clone()),
                        _ => None,
                    };
                    let form = self.open_form(vault, Some(entry), read.folder, form);
                    form.site = site;
                    form.filled_from = Some(read.updated_at);
                }
                self.measure_followup()
            }
            Err(e) => self.read_failed(e),
        }
    }

    /// "Save" with the fields the window holds. A title over 512 bytes is refused with its
    /// message and no core call (§4.3). Otherwise the write runs with the form busy. On success
    /// the form closes and the item shows; on an error the form shows why. A Secret form is the
    /// controller's own, not the window's: `save_secret` (a `KindForm::Secret` here does
    /// nothing).
    pub fn save_edit(this: &Arc<Mutex<Self>>, rt: &RtHandle, kind: KindForm) {
        if !matches!(kind, KindForm::Secret(_)) {
            Self::save_form(this, rt, Some(kind));
        }
    }

    /// "Save" of a Secret form (Task 7, R79): the controller holds the form, so nothing comes
    /// from the window and nothing is copied for the call. Refused with no core call as
    /// `save_edit`, and also with a message of the form (R64: a field name; the size over the
    /// limit, from the controller's last measure, R63) or while a file loads (R77).
    pub fn save_secret(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        Self::save_form(this, rt, None);
    }

    /// The save of the open form: with `fields` from the window (they replace the form's), or
    /// with none for the controller's own Secret form.
    fn save_form(this: &Arc<Mutex<Self>>, rt: &RtHandle, fields: Option<KindForm>) {
        let (core, vault, target, folder, filled_from, generation, change) = {
            let mut c = Self::guard(this);
            let core = c.node.core().clone();
            // R77: a Secret form waits for the load of a file.
            let loading = c.secret_loading();
            let Some(form) = c.ui.edit.as_mut() else {
                return;
            };
            if form.busy {
                return;
            }
            match fields {
                Some(kind) if kind.kind() == form.kind.kind() => form.kind = kind,
                None if matches!(form.kind, KindForm::Secret(_)) => {}
                _ => return,
            }
            form.error = None;
            form.title_error = form.kind.title().and_then(title_error);
            if form.title_error.is_some() {
                return;
            }
            if let KindForm::Secret(s) = &mut form.kind {
                s.check();
                if !s.errors.is_empty() || loading {
                    return;
                }
            }
            let Some(change) = form.kind.change() else {
                return;
            };
            form.busy = true;
            (
                core,
                form.vault,
                form.entry,
                (form.folder, form.folder_picked),
                form.filled_from,
                form.generation,
                change,
            )
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || write(&core, vault, target, folder, filled_from, change),
            move |c| c.save_ended(generation),
            move |c, result| c.apply_save(vault, generation, result),
        );
    }

    /// The end of the save of form `generation`, in every completion: in any session, and also
    /// after a panic of the write, when `apply_save` does not run (R59). Public so that a test
    /// can end a save the way a panic does.
    pub fn save_ended(&mut self, generation: u64) -> Vec<Followup> {
        self.entry_saves += 1;
        if let Some(form) = self.ui.edit.as_mut().filter(|f| f.generation == generation) {
            form.busy = false;
        }
        Vec::new()
    }

    fn apply_save(
        &mut self,
        vault: VaultId,
        generation: u64,
        result: std::result::Result<EntryId, SaveFailure>,
    ) -> Vec<Followup> {
        let form = self.ui.edit.as_mut().filter(|f| f.generation == generation);
        match result {
            // A form closed meanwhile: the item is saved; the list shows it.
            Ok(_) if form.is_none() => Vec::new(),
            Ok(entry) => {
                self.ui.edit = None;
                self.show_entry(vault, entry);
                vec![Followup::LoadDetail]
            }
            Err(SaveFailure::Core(Error::Locked)) => Vec::new(),
            Err(e) => {
                match form {
                    Some(form) => {
                        form.busy = false;
                        form.error = Some(save_error(&e));
                    }
                    // R58: a navigation closed the form during the save; the reason still shows.
                    None => self.ui.toast = Some(save_error(&e)),
                }
                Vec::new()
            }
        }
    }

    /// "Cancel": the form closes; nothing is saved. R58: nothing happens while a save runs (it
    /// cannot stop the write; the window disables the button too).
    pub fn cancel_edit(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let followups = Self::guard(this).close_form();
        Self::run_followups(this, rt, followups);
    }

    /// The form closes; the detail of the selected item, which the form replaced, is read again
    /// (R54).
    fn close_form(&mut self) -> Vec<Followup> {
        if self.ui.edit.as_ref().is_none_or(|f| f.busy) {
            return Vec::new();
        }
        let Some(form) = self.ui.edit.take() else {
            return Vec::new();
        };
        self.ui.action_generation += 1;
        match form.shown_before {
            Some((vault, entry)) if self.ui.selected_entry == Some(entry) => {
                self.ui.detail = Some(EntryDetail::loading(vault, entry));
                vec![Followup::LoadDetail]
            }
            _ => Vec::new(),
        }
    }

    /// The site of the passkey that the open form edits (its `rp_id`, kept when the form was
    /// filled): the form shows it and does not edit it.
    pub fn form_site(&self) -> Option<String> {
        self.ui.edit.as_ref()?.site.clone()
    }

    /// The warning over Save when this Mac's own device identity is forked in the form's vault
    /// (1B carry-forward, SQ40): its writes succeed here but never sync.
    pub fn own_fork_warning(&self) -> Option<&'static str> {
        let form = self.ui.edit.as_ref()?;
        let view = self.ui.vaults.iter().find(|v| v.summary.id == form.vault)?;
        view.summary
            .forked
            .iter()
            .any(|m| m.is_self)
            .then_some(OWN_FORK)
    }

    // ------------------------------------------------------------------- the generator

    /// "Generate…" in a Login form: the panel opens with the default choices and a first value.
    pub fn open_generator(&mut self) {
        let Some(form) = self
            .ui
            .edit
            .as_mut()
            .filter(|f| matches!(f.kind, KindForm::Login(_)))
        else {
            return;
        };
        let mut generator = GeneratorState {
            options: GeneratorOptions::default(),
            value: None,
            error: None,
        };
        generator.run();
        form.generator = Some(generator);
    }

    /// A changed choice, or "Regenerate": a new value from core (`generator::generate`, no store
    /// call), or core's reason for a refusal.
    pub fn generate(&mut self, options: GeneratorOptions) {
        if let Some(generator) = self.ui.edit.as_mut().and_then(|f| f.generator.as_mut()) {
            generator.options = options;
            generator.run();
        }
    }

    pub fn close_generator(&mut self) {
        if let Some(form) = self.ui.edit.as_mut() {
            form.generator = None;
        }
    }

    // --------------------------------------------------------- delete, lost versions

    /// "Delete": the confirmation first (R12: the delete syncs to every device of the vault,
    /// and v1 has no restore). Also for an item whose read failed (R11): only the ids count.
    pub fn delete_entry(&mut self) {
        let Some(detail) = self.shown_detail() else {
            return;
        };
        let (vault, entry) = (detail.vault, detail.entry);
        // R81: not while the item moves to another vault.
        if self.is_moving(vault, entry) {
            return;
        }
        // R60 (m5): an item whose read failed has no view; its list row names it.
        let title = match &detail.view {
            Some(view) => view.title.clone(),
            None => self
                .summary(entry)
                .map(|s| s.title.clone())
                .unwrap_or_default(),
        };
        self.ui.modals.push_front(Modal::Confirm {
            text: delete_text(&title),
            action: ConfirmAction::DeleteEntry { vault, entry },
        });
    }

    /// The front dialog, if it is a confirmation that this window shows (Task 9 adds its own).
    pub fn confirm_vm(&self) -> Option<ConfirmVm> {
        let Modal::Confirm { text, action } = self.ui.modals.front()? else {
            return None;
        };
        let (title, confirm) = match action {
            ConfirmAction::DeleteEntry { .. } => ("Delete item", "Delete"),
            // Task 8.
            ConfirmAction::DeleteFolder { .. } => ("Delete folder", "Delete"),
            ConfirmAction::MoveToVault { .. } => ("Move to vault", "Move"),
            ConfirmAction::LeaveVault(_) => return None,
        };
        Some(ConfirmVm {
            title: title.into(),
            text: text.clone(),
            confirm: confirm.into(),
        })
    }

    /// The confirm button of the front confirmation: the delete of an item, and (Task 8,
    /// `folders.rs`) the delete of a folder and the move of an item to another vault.
    pub fn confirm_modal(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let action = {
            let mut c = Self::guard(this);
            let action = match c.ui.modals.front() {
                // Task 9 confirms its own.
                Some(Modal::Confirm { action, .. })
                    if !matches!(action, ConfirmAction::LeaveVault(_)) =>
                {
                    *action
                }
                _ => return,
            };
            c.ui.modals.pop_front();
            action
        };
        match action {
            ConfirmAction::DeleteEntry { vault, entry } => {
                Self::entry_delete(this, rt, vault, entry)
            }
            ConfirmAction::DeleteFolder { vault, folder } => {
                Self::folder_delete(this, rt, vault, folder);
            }
            ConfirmAction::MoveToVault { from, entry, to } => {
                Self::item_move(this, rt, from, entry, to);
            }
            ConfirmAction::LeaveVault(_) => {}
        }
    }

    /// The confirmed delete of an item.
    fn entry_delete(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId, entry: EntryId) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking(
            this,
            rt,
            move || core.entry().delete(vault, entry),
            move |c, result| {
                match result {
                    // R68: core needs a readable current record to delete; for an item that the
                    // list still holds, `NotFound` means it refused (no tombstone, the row
                    // stays), not that the item is gone.
                    Err(Error::NotFound) if c.in_list_state(vault, entry) => {
                        c.delete_refused(vault, entry);
                    }
                    // Gone (also when another device deleted it first); its `EntriesChanged`
                    // reloads the list.
                    Ok(()) | Err(Error::NotFound) => {
                        if c.ui.selected_entry == Some(entry) {
                            c.ui.deselect_entry();
                        }
                    }
                    Err(Error::Locked) => {}
                    Err(e) => c.ui.toast = Some(format!("Could not delete the item: {e}")),
                }
                Vec::new()
            },
        );
    }

    /// The list state that the controller holds (the list of the selection and the search
    /// results) has `entry` of `vault`. No core call (R45: no extra `entry().list`).
    fn in_list_state(&self, vault: VaultId, entry: EntryId) -> bool {
        self.ui
            .rows
            .iter()
            .chain(&self.ui.results)
            .any(|s| s.vault == vault && s.id == entry)
    }

    /// R68: the text in the item's detail, which stays; a toast when that detail is gone.
    fn delete_refused(&mut self, vault: VaultId, entry: EntryId) {
        let shown = self.ui.selected_entry == Some(entry);
        match self
            .ui
            .detail
            .as_mut()
            .filter(|d| shown && d.vault == vault && d.entry == entry)
        {
            Some(detail) => detail.delete_refused = true,
            None => self.ui.toast = Some(DELETE_REFUSED.into()),
        }
    }

    /// Cancel, or Escape, on the front confirmation.
    pub fn dismiss_modal(&mut self) {
        if matches!(self.ui.modals.front(), Some(Modal::Confirm { .. })) {
            self.ui.modals.pop_front();
        }
    }

    /// "Dismiss" on the lost-version notice (§4.4, SQ27): the lost versions of the item are
    /// stored as dismissed on this device. Core sends no `EntriesChanged` for it, so the rows
    /// (their warning mark) and the detail reload here.
    pub fn dismiss_lost_version(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, vault, entry) = {
            let c = Self::guard(this);
            let Some(d) = c.shown_detail() else {
                return;
            };
            (c.node.core().clone(), d.vault, d.entry)
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || core.entry().dismiss_lost_versions(vault, entry),
            move |c, result| match result {
                Ok(()) => vec![Followup::ReloadRows(vault)],
                Err(Error::Locked) => Vec::new(),
                Err(e) => {
                    c.ui.toast = Some(format!("Could not dismiss the notice: {e}"));
                    Vec::new()
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_of_unix_milliseconds() {
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(1_700_000_000_000), "2023-11-14");
        assert_eq!(date_of(951_782_400_000), "2000-02-29");
        assert_eq!(date_of(4_102_444_800_000), "2100-01-01");
    }

    #[test]
    fn numbers_group_by_thousands() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(512), "512");
        assert_eq!(grouped(65_536), "65,536");
        assert_eq!(grouped(1_234_567), "1,234,567");
    }

    #[test]
    fn urls_one_per_line() {
        assert_eq!(
            urls_of(" a \r\n\n b\n  \n"),
            ["a".to_owned(), "b".to_owned()]
        );
        assert!(urls_of("").is_empty());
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

    /// R57, R60 (m6): the texts of a failed save. `OwnHistoryBehind` comes only while a sync
    /// session restores this device's own records (`Core::block_writes`, crate-private in core),
    /// so the desktop tests check its text here.
    #[test]
    fn save_failures_have_their_texts() {
        let text = |f: SaveFailure| save_error(&f);
        assert_eq!(
            text(SaveFailure::Core(Error::TooLarge {
                size: 70_123,
                limit: 65_536
            })),
            "This item is too large (70,123 of 65,536 bytes)."
        );
        assert_eq!(text(SaveFailure::Core(Error::OwnHistoryBehind)), BEHIND);
        assert_eq!(
            BEHIND,
            "Catching up with your other devices — try again in a moment."
        );
        assert_eq!(text(SaveFailure::Core(Error::NotFound)), DELETED);
        assert_eq!(text(SaveFailure::Deleted), DELETED);
        assert_eq!(text(SaveFailure::Changed), CHANGED);
        // R85: no core reason in the text.
        assert_eq!(
            text(SaveFailure::Core(Error::Schema("a core reason".into()))),
            "Could not save the item. Try again."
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
