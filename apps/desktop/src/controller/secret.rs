//! The `Secret` kind (Task 7, ADR 0023, spec §8): named fields of multiline text or bytes, the
//! notes and the `confirm_on_use` flag, in one record.
//!
//! The form lives here, in the controller, and not in the window as the other forms do: a bytes
//! value never reaches a Slint property (R65), and the size meter (R63) measures the whole item
//! after each change. The window sends each edit (the `secret_*` methods, from `edited`
//! callbacks: never from a `changed` handler, Task 3 m7) and draws the rows of
//! `SecretForm.fields` again only when [`AppController::secret_layout`] changes: a field added,
//! moved or removed, a toggle, a loaded file. The typing stays in the window's inputs.
//!
//! Three counters ([`SecretTrack`]):
//! - `revision` (R62) goes up when a field is added, moved or removed. A file load carries it,
//!   with the form number and the action generation (R53), so its bytes land only in the field
//!   that the user chose, or nowhere. Each target has its own serial too (R77): of the loads
//!   started for one field, only the last one lands, whatever order they end in; and while a
//!   load of the form runs, Save waits ("Loading the file…").
//! - `changes` (R63) goes up on every change. A measure carries it; the result of an older state
//!   is dropped.
//! - `layout` goes up on every change that the window does not draw by itself.
//!
//! The size meter (R63): `Timing::measure_debounce` (300 ms) after the last change, one pending
//! timer (a newer change aborts the older one), then `entry().measure()` on the blocking pool, of
//! the item that a save would write: a new item, or the stored item with the form's body (its id,
//! folder and creation time count in the size). Save uses the last size known; core's `TooLarge`
//! stays the backstop.
//!
//! Files (R62). A load reads a regular file of at most 65,536 bytes: its length first, then at
//! most one byte more, into a buffer that zeroizes on drop. "Save to file" reads the item again
//! (the detail holds no bytes) and writes the field's bytes into a new file for the owner only
//! (mode 0600) next to the chosen path, then renames it over the path (R75): a symlink there is
//! replaced, not followed, and a failure leaves the old file as it was. Both run through
//! `dispatch_blocking_finally`; a message names the file, never a folder above it, and never a
//! byte of its content. The panels (`rfd`) open in the bridge, which hands over the path.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use zeroize::Zeroizing;

use super::entries::{FieldRow, MASK, grouped, too_large};
use super::{AppController, Followup, KindForm, SlowTimerProbe};
use crate::core_api::{
    Core, Entry, EntryBody, EntryId, Error, FIELD_NAME_LIMIT, RECORD_LIMIT, Result, Secret,
    SecretField, SecretValue, Transport, VaultId,
};
use crate::runtime::RtHandle;

/// The messages of the form (R62, R64, verbatim).
const EMPTY_NAME: &str = "Each field needs a name.";
const DUPLICATE_NAME: &str = "Two fields have the same name.";
const LONG_NAME: &str = "A field name can have at most 128 bytes.";
const FILE_TOO_LARGE: &str = "This file is too large for one item (at most 65,536 bytes).";
const NOT_REGULAR: &str = "This file cannot be loaded: it is not a regular file.";
/// R77: the meter while a file of the form loads.
const LOADING: &str = "Loading the file…";
/// R64: the detail line of the flag, and the label of the form's toggle (the bridge writes it).
pub const CONFIRM_LINE: &str = "Ask before a connected app uses this item";
/// The detail row of a field is `field:<name>` (names are unique, ADR 0023), apart from the
/// rows of the other kinds ("notes", "password", …).
const FIELD: &str = "field:";

/// The edit form of a Secret. `size` is the last measure (0: not measured yet), `limit` the
/// record limit, `errors` the messages that block Save (R64). No `Debug`: the values are secrets
/// (`Zeroizing`, wiped on drop).
#[derive(Clone, PartialEq)]
pub struct SecretForm {
    pub title: String,
    pub fields: Vec<SecretFieldForm>,
    pub notes: String,
    pub confirm_on_use: bool,
    pub size: usize,
    pub limit: usize,
    pub errors: Vec<String>,
}

impl Default for SecretForm {
    /// The form of a new Secret: no field, not measured, the record limit (65,536 bytes).
    fn default() -> Self {
        SecretForm {
            title: String::new(),
            fields: Vec::new(),
            notes: String::new(),
            confirm_on_use: false,
            size: 0,
            limit: RECORD_LIMIT,
            errors: Vec::new(),
        }
    }
}

/// One field of the form.
#[derive(Clone, PartialEq)]
pub struct SecretFieldForm {
    pub name: String,
    pub value: FieldValueForm,
    pub concealed: bool,
}

/// A text (multiline), or the bytes of a file (`len` = `data.len()`).
#[derive(Clone, PartialEq)]
pub enum FieldValueForm {
    Text(Zeroizing<String>),
    Bytes {
        len: usize,
        data: Zeroizing<Vec<u8>>,
    },
}

impl FieldValueForm {
    /// "20,480 bytes" for a bytes value: all that the window shows of it (R64, R65); none for a
    /// text.
    pub fn size_label(&self) -> Option<String> {
        match self {
            FieldValueForm::Bytes { len, .. } => Some(bytes_text(*len)),
            FieldValueForm::Text(_) => None,
        }
    }
}

impl SecretForm {
    /// The meter line: "Loading the file…" while a file of the form loads (R77, `loading`),
    /// else `size_text`.
    pub fn meter_text(&self, loading: bool) -> String {
        if loading {
            LOADING.to_owned()
        } else {
            self.size_text()
        }
    }

    /// The meter: "1,234 of 65,536 bytes"; empty before the first measure (no record is 0
    /// bytes).
    pub fn size_text(&self) -> String {
        if self.size == 0 {
            return String::new();
        }
        format!("{} of {} bytes", grouped(self.size), grouped(self.limit))
    }

    /// The messages that block Save, in this order: an empty name, two names the same (exact
    /// strings; empty names have their own message), a name over 128 bytes, the size over the
    /// limit (the global text).
    pub(super) fn check(&mut self) {
        let mut errors = Vec::new();
        if self.fields.iter().any(|f| f.name.is_empty()) {
            errors.push(EMPTY_NAME.to_owned());
        }
        let mut seen = HashSet::new();
        if self
            .fields
            .iter()
            .filter(|f| !f.name.is_empty())
            .any(|f| !seen.insert(f.name.as_str()))
        {
            errors.push(DUPLICATE_NAME.to_owned());
        }
        if self.fields.iter().any(|f| f.name.len() > FIELD_NAME_LIMIT) {
            errors.push(LONG_NAME.to_owned());
        }
        if self.size > self.limit {
            errors.push(too_large(self.size, self.limit));
        }
        self.errors = errors;
    }

    /// The form of a stored Secret, not measured yet.
    pub(super) fn of(s: &Secret) -> SecretForm {
        let mut form = SecretForm {
            title: s.title.clone(),
            fields: s
                .fields
                .iter()
                .map(|f| SecretFieldForm {
                    name: f.name.clone(),
                    value: match &f.value {
                        SecretValue::Text(text) => {
                            FieldValueForm::Text(Zeroizing::new(text.clone()))
                        }
                        SecretValue::Bytes(data) => FieldValueForm::Bytes {
                            len: data.len(),
                            data: Zeroizing::new(data.clone()),
                        },
                    },
                    concealed: f.concealed,
                })
                .collect(),
            notes: s.notes.clone(),
            confirm_on_use: s.confirm_on_use,
            ..SecretForm::default()
        };
        form.check();
        form
    }

    /// The body that a save, or a measure, writes. The core types zeroize on drop.
    pub(super) fn body(&self) -> EntryBody {
        EntryBody::Secret(Secret {
            title: self.title.clone(),
            fields: self
                .fields
                .iter()
                .map(|f| SecretField {
                    name: f.name.clone(),
                    value: match &f.value {
                        FieldValueForm::Text(text) => SecretValue::Text(text.as_str().to_owned()),
                        FieldValueForm::Bytes { data, .. } => SecretValue::Bytes(data.to_vec()),
                    },
                    concealed: f.concealed,
                })
                .collect(),
            notes: self.notes.clone(),
            confirm_on_use: self.confirm_on_use,
        })
    }
}

/// Where the bytes of a file go (R62): the action generation (R53), the form's number, its
/// revision, the field, and the target's own serial (R77).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileTarget {
    pub generation: u64,
    pub form: u64,
    pub revision: u64,
    pub field: usize,
    pub serial: u64,
}

/// The state of the form that a measure is for (R63): the form's number and its change count.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MeasureTarget {
    pub form: u64,
    pub change: u64,
}

/// The counters of the Secret form (see the module doc), its measure timer, and what the tests
/// settle on: the measures started and the file loads and saves ended.
#[derive(Default)]
pub(super) struct SecretTrack {
    revision: u64,
    changes: u64,
    layout: u64,
    timer: Option<tokio::task::AbortHandle>,
    /// R77: the last serial given to a file target.
    serials: u64,
    /// R77: the serial of the last load started for each (form, field).
    latest: HashMap<(u64, usize), u64>,
    /// R77: the loads that run (they end in any session): serial → form.
    pending: HashMap<u64, u64>,
    pub(super) measures: u64,
    pub(super) files: u64,
}

impl SecretTrack {
    /// The pending measure timer goes (a new session; a newer change).
    pub(super) fn abort_timer(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
    }
}

/// "20,480 bytes"; "1 byte" (R64 amended, R80).
fn bytes_text(len: usize) -> String {
    if len == 1 {
        "1 byte".to_owned()
    } else {
        format!("{} bytes", grouped(len))
    }
}

/// The detail rows of a Secret (§8, ADR 0023): each field in its order, labelled by its name,
/// then the notes. A text is multiline and has a copy button; a concealed one shows "••••••"
/// until Show. A bytes value shows its size and "Save to file", never its content (R65).
pub(super) fn rows(s: &Secret) -> Vec<FieldRow> {
    let mut rows: Vec<FieldRow> = s
        .fields
        .iter()
        .map(|f| {
            let (value, text) = match &f.value {
                SecretValue::Text(_) if f.concealed => (MASK.to_owned(), true),
                SecretValue::Text(text) => (text.clone(), true),
                SecretValue::Bytes(data) => (bytes_text(data.len()), false),
            };
            FieldRow {
                field: format!("{FIELD}{}", f.name),
                label: f.name.clone(),
                value,
                concealed: text && f.concealed,
                copyable: text,
                multiline: text,
                file: !text,
                note: None,
            }
        })
        .collect();
    if !s.notes.is_empty() {
        rows.push(FieldRow {
            field: "notes".into(),
            label: "Notes".into(),
            value: s.notes.clone(),
            concealed: false,
            copyable: true,
            multiline: true,
            file: false,
            note: None,
        });
    }
    rows
}

/// The text of detail row `field` of a Secret, for Show and Copy; none for a bytes value.
pub(super) fn field_text(s: &Secret, field: &str) -> Option<Zeroizing<String>> {
    if field == "notes" {
        return Some(Zeroizing::new(s.notes.clone()));
    }
    match &named(s, field)?.value {
        SecretValue::Text(text) => Some(Zeroizing::new(text.clone())),
        SecretValue::Bytes(_) => None,
    }
}

/// The field of detail row `field` (`field:<name>`).
fn named<'a>(s: &'a Secret, field: &str) -> Option<&'a SecretField> {
    let name = field.strip_prefix(FIELD)?;
    s.fields.iter().find(|f| f.name == name)
}

/// The wire size of the record that a save of `body` would write (`write` in `entries.rs`): a
/// new item in `folder`, or the stored item `target` with this body, in `folder` when the user
/// `picked` it (R70, Task 8).
fn measure(
    core: &Core,
    vault: VaultId,
    target: Option<EntryId>,
    (folder, picked): (Option<EntryId>, bool),
    body: EntryBody,
) -> Result<usize> {
    let entry = match target {
        None => Entry {
            folder,
            ..Entry::new(body)
        },
        Some(id) => {
            let stored = core.entry().get(vault, id)?;
            Entry {
                body,
                folder: if picked { folder } else { stored.folder },
                ..stored
            }
        }
    };
    core.entry().measure(vault, &entry)
}

/// The last part of `path` ("keystore.p12"): the only part of a path that a message names.
fn file_label(path: &Path) -> String {
    path.file_name().map_or_else(
        || "the file".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// The bytes of the file of a load (R62, R76): a regular file of at most 65,536 bytes.
///
/// A FIFO or a device can block an open (a FIFO waits for a writer) and a pool thread with it,
/// so the path must name a regular file before the open; the open is non-blocking, in case the
/// path changed to such a file since; and the opened file is checked again. Its length comes
/// first, so a larger file is refused unread; then at most one byte more than the limit is read
/// (a file that grew is refused too), into a buffer of fixed size, so no smaller copy is left
/// behind by a growing buffer.
fn read_file(path: &Path) -> std::result::Result<Zeroizing<Vec<u8>>, String> {
    // R184 (R85): the file's name only; the OS reason goes to stderr.
    let failed = |e: io::Error| {
        eprintln!("p2pass-desktop: could not read a file: {e}");
        format!("Could not read “{}”.", file_label(path))
    };
    if !fs::metadata(path).map_err(failed)?.is_file() {
        return Err(NOT_REGULAR.into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(failed)?;
    let meta = file.metadata().map_err(failed)?;
    if !meta.is_file() {
        return Err(NOT_REGULAR.into());
    }
    // The bounded read below is the second guard (a file that grew since); this check stays
    // because it refuses a large file without reading any of it.
    if meta.len() > RECORD_LIMIT as u64 {
        return Err(FILE_TOO_LARGE.into());
    }
    let mut buffer = Zeroizing::new(vec![0u8; RECORD_LIMIT + 1]);
    let mut len = 0;
    while len < buffer.len() {
        match file.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(failed(e)),
        }
    }
    if len > RECORD_LIMIT {
        return Err(FILE_TOO_LARGE.into());
    }
    // The bytes after `len` are zero; the whole buffer is wiped on drop.
    buffer.truncate(len);
    Ok(buffer)
}

/// Writes `data` to `path` for its owner only (R75, amends R62): a new file in the same folder
/// (`create_new`, mode 0600, a random name: nothing else is opened or truncated), every byte,
/// `sync_all`, then a rename over `path`. The rename replaces what is at `path`, a symlink too,
/// and never follows it. On a failure the temporary file goes and the old file stays as it was.
fn write_file(path: &Path, data: &[u8]) -> std::result::Result<(), String> {
    // R184 (R85): the file's name only; the OS reason goes to stderr.
    let failed = |e: io::Error| {
        eprintln!("p2pass-desktop: could not save a file: {e}");
        format!("Could not save “{}”.", file_label(path))
    };
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    let temporary = folder.join(format!(
        ".p2pass-{:016x}.tmp",
        RandomState::new().hash_one((std::process::id(), SystemTime::now()))
    ));
    // On an error here nothing was made: no file of another program is removed.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(failed)?;
    write_then_rename(file, data, &temporary, path).map_err(|e| {
        let _ = fs::remove_file(&temporary);
        failed(e)
    })
}

fn write_then_rename(mut file: File, data: &[u8], temporary: &Path, path: &Path) -> io::Result<()> {
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, path)
}

/// Why a "Save to file" wrote nothing.
enum Export {
    /// The item could not be read again, or it has no such bytes field now.
    Read(Error),
    /// The message of a failed write.
    Write(String),
}

/// "Save to file", on the blocking pool: the item is read again and the bytes of row `field`
/// go to `path`. The read item zeroizes on drop.
fn export(
    core: &Core,
    vault: VaultId,
    entry: EntryId,
    field: &str,
    path: &Path,
) -> std::result::Result<(), Export> {
    let read = core.entry().get(vault, entry).map_err(Export::Read)?;
    let EntryBody::Secret(secret) = &read.body else {
        return Err(Export::Read(Error::NotFound));
    };
    match named(secret, field).map(|f| &f.value) {
        Some(SecretValue::Bytes(data)) => write_file(path, data).map_err(Export::Write),
        // Changed on another device: the detail reads it again.
        _ => Err(Export::Read(Error::NotFound)),
    }
}

impl<T: Transport> AppController<T> {
    /// The open Secret form and its number.
    fn secret_form(&self) -> Option<(&SecretForm, u64)> {
        let form = self.ui.edit.as_ref()?;
        match &form.kind {
            KindForm::Secret(secret) => Some((secret, form.generation)),
            _ => None,
        }
    }

    fn secret_form_mut(&mut self) -> Option<&mut SecretForm> {
        match &mut self.ui.edit.as_mut()?.kind {
            KindForm::Secret(secret) => Some(secret),
            _ => None,
        }
    }

    /// `edit` on the open Secret form. When it changed something (it returns `true`), the
    /// messages are checked again and a measure is due. `reorder`: a field was added, moved or
    /// removed (R62); `redraw`: the window does not show the change by itself.
    fn secret_change(
        &mut self,
        reorder: bool,
        redraw: bool,
        edit: impl FnOnce(&mut SecretForm) -> bool,
    ) -> Vec<Followup> {
        let Some(form) = self.secret_form_mut() else {
            return Vec::new();
        };
        if !edit(form) {
            return Vec::new();
        }
        form.check();
        self.secret.changes += 1;
        if reorder {
            self.secret.revision += 1;
        }
        if redraw {
            self.secret.layout += 1;
        }
        vec![Followup::MeasureSecret]
    }

    /// Task 8: the folder of the open form changed (its picker). A Secret form measures again: the
    /// folder counts in the size (R63). Nothing for another kind.
    pub(super) fn secret_folder_changed(&mut self) -> Vec<Followup> {
        if self.secret_form_mut().is_none() {
            return Vec::new();
        }
        self.secret.changes += 1;
        vec![Followup::MeasureSecret]
    }

    /// The number of the rows that the window draws for the open Secret form: it changes when a
    /// field is added, moved or removed, toggled, or loaded from a file (not when the user types).
    pub fn secret_layout(&self) -> u64 {
        self.secret.layout
    }

    /// The title, at each edit in the window.
    pub fn secret_set_title(&mut self, title: String) -> Vec<Followup> {
        self.secret_change(false, false, |f| {
            f.title = title;
            true
        })
    }

    /// The notes, at each edit in the window.
    pub fn secret_set_notes(&mut self, notes: String) -> Vec<Followup> {
        self.secret_change(false, false, |f| {
            f.notes = notes;
            true
        })
    }

    /// "Add text field" (`bytes` false) or "Add file field" (true): a field at the end, with no
    /// name yet (its message shows until it has one), an empty text or no bytes.
    pub fn secret_add_field(&mut self, bytes: bool) -> Vec<Followup> {
        self.secret_change(true, true, |f| {
            let value = if bytes {
                FieldValueForm::Bytes {
                    len: 0,
                    data: Zeroizing::new(Vec::new()),
                }
            } else {
                FieldValueForm::Text(Zeroizing::default())
            };
            f.fields.push(SecretFieldForm {
                name: String::new(),
                value,
                concealed: false,
            });
            true
        })
    }

    /// The name of field `field`, at each edit in the window.
    pub fn secret_rename_field(&mut self, field: usize, name: String) -> Vec<Followup> {
        self.secret_change(false, false, |f| match f.fields.get_mut(field) {
            Some(target) => {
                target.name = name;
                true
            }
            None => false,
        })
    }

    /// "Up" and "Down": field `from` moves to place `to`; the fields between shift. An index out
    /// of range does nothing.
    pub fn secret_move_field(&mut self, from: usize, to: usize) -> Vec<Followup> {
        self.secret_change(true, true, |f| {
            let n = f.fields.len();
            if from >= n || to >= n || from == to {
                return false;
            }
            let moved = f.fields.remove(from);
            f.fields.insert(to, moved);
            true
        })
    }

    /// "Remove" on field `field` (its value is wiped on drop).
    pub fn secret_remove_field(&mut self, field: usize) -> Vec<Followup> {
        self.secret_change(true, true, |f| {
            if field >= f.fields.len() {
                return false;
            }
            f.fields.remove(field);
            true
        })
    }

    /// The text of text field `field`, at each edit in the window; a bytes field stays as it is.
    pub fn secret_set_text(&mut self, field: usize, text: Zeroizing<String>) -> Vec<Followup> {
        self.secret_change(false, false, |f| match f.fields.get_mut(field) {
            Some(SecretFieldForm {
                value: FieldValueForm::Text(old),
                ..
            }) => {
                *old = text;
                true
            }
            _ => false,
        })
    }

    /// The "Concealed" toggle of field `field`: the detail shows its value only after a click.
    pub fn secret_toggle_concealed(&mut self, field: usize) -> Vec<Followup> {
        self.secret_change(false, true, |f| match f.fields.get_mut(field) {
            Some(target) => {
                target.concealed = !target.concealed;
                true
            }
            None => false,
        })
    }

    /// The toggle "Ask before a connected app uses this item" (ADR 0023 `confirm_on_use`).
    pub fn secret_toggle_confirm(&mut self) -> Vec<Followup> {
        self.secret_change(false, false, |f| {
            f.confirm_on_use = !f.confirm_on_use;
            true
        })
    }

    // ------------------------------------------------------------------------------- files

    /// Where the bytes of a file for field `field` of the open Secret form go (R62), with a new
    /// serial (R77); `None` without such a field, and for a text field. The bridge takes it
    /// before the open panel shows.
    pub fn file_target(&mut self, field: usize) -> Option<FileTarget> {
        let (form, number) = self.secret_form()?;
        if !matches!(form.fields.get(field)?.value, FieldValueForm::Bytes { .. }) {
            return None;
        }
        let (generation, revision) = (self.ui.action_generation, self.secret.revision);
        self.secret.serials += 1;
        Some(FileTarget {
            generation,
            form: number,
            revision,
            field,
            serial: self.secret.serials,
        })
    }

    /// `target` still names the same bytes field of the same form: the same action generation
    /// (R53), form, revision (R62) and field.
    fn target_current(&self, target: &FileTarget) -> bool {
        self.secret_form().is_some_and(|(form, number)| {
            number == target.form
                && self.ui.action_generation == target.generation
                && self.secret.revision == target.revision
                && matches!(
                    form.fields.get(target.field).map(|f| &f.value),
                    Some(FieldValueForm::Bytes { .. })
                )
        })
    }

    /// The panel of "Add file field…" was cancelled (R80): the empty field that the click added
    /// goes, if `target` still names it and it holds no bytes yet.
    pub fn secret_cancel_added_field(&mut self, target: FileTarget) -> Vec<Followup> {
        let empty = self.secret_form().is_some_and(|(form, _)| {
            matches!(
                form.fields.get(target.field).map(|f| &f.value),
                Some(FieldValueForm::Bytes { len: 0, .. })
            )
        });
        if !empty || !self.target_current(&target) {
            return Vec::new();
        }
        self.secret_remove_field(target.field)
    }

    /// The panel gave a file for `target`: its load starts (R77). It is now the field's last
    /// load, and the form's Save waits for it. `false` for a target that is not current: no load
    /// then. A target whose panel was cancelled never starts, so it changes nothing.
    pub fn begin_secret_load(&mut self, target: FileTarget) -> bool {
        if !self.target_current(&target) {
            return false;
        }
        let track = &mut self.secret;
        track.latest.retain(|(form, _), _| *form == target.form);
        track
            .latest
            .insert((target.form, target.field), target.serial);
        track.pending.insert(target.serial, target.form);
        true
    }

    /// The load with `serial` has ended (in any session, also after a panic).
    pub fn end_secret_load(&mut self, serial: u64) {
        self.secret.pending.remove(&serial);
    }

    /// A load of the open Secret form runs (R77): its meter says so and Save waits.
    pub fn secret_loading(&self) -> bool {
        self.secret_form()
            .is_some_and(|(_, number)| self.secret.pending.values().any(|f| *f == number))
    }

    /// "Load from file…" for `target`, with the file that the open panel gave (R62, R77).
    pub fn secret_load_file(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        target: FileTarget,
        path: PathBuf,
    ) {
        if !Self::guard(this).begin_secret_load(target) {
            return;
        }
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || read_file(&path),
            move |c| {
                c.secret.files += 1;
                c.end_secret_load(target.serial);
                Vec::new()
            },
            move |c, result| c.apply_secret_load(target, result),
        );
    }

    /// The result of a file load for `target` (R62, R77): the bytes replace the field's value
    /// only while the target is current (the same action generation, form, revision and field)
    /// and its load is the field's last one; a failure shows its message in the form. Public so
    /// that a test can give it a stale target.
    pub fn apply_secret_load(
        &mut self,
        target: FileTarget,
        result: std::result::Result<Zeroizing<Vec<u8>>, String>,
    ) -> Vec<Followup> {
        let last = self.secret.latest.get(&(target.form, target.field));
        if !self.target_current(&target) || last != Some(&target.serial) {
            return Vec::new();
        }
        let Some(form) = self.ui.edit.as_mut() else {
            return Vec::new();
        };
        match result {
            Ok(data) => {
                form.error = None;
                self.secret_change(false, true, |f| {
                    f.fields[target.field].value = FieldValueForm::Bytes {
                        len: data.len(),
                        data,
                    };
                    true
                })
            }
            Err(message) => {
                form.error = Some(message);
                Vec::new()
            }
        }
    }

    /// "Save to file" on bytes row `field` of the detail, with the file that the save panel gave
    /// (R62): the item is read again and the field's bytes go to `path`. A failure shows in a
    /// toast while the item still shows (R53); a read error is handled as for Copy (R11).
    pub fn secret_save_file(this: &Arc<Mutex<Self>>, rt: &RtHandle, field: &str, path: PathBuf) {
        let (core, target, generation) = {
            let c = Self::guard(this);
            (
                c.node.core().clone(),
                c.row_target(field, |r| r.file),
                c.ui.action_generation,
            )
        };
        let Some((vault, entry)) = target else {
            return;
        };
        let field = field.to_owned();
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || export(&core, vault, entry, &field, &path),
            |c| {
                c.secret.files += 1;
                Vec::new()
            },
            move |c, result| {
                if generation != c.ui.action_generation || !c.is_current(vault, entry) {
                    return Vec::new();
                }
                match result {
                    Ok(()) => Vec::new(),
                    Err(Export::Read(e)) => c.read_failed(e),
                    Err(Export::Write(text)) => {
                        c.ui.toast = Some(text);
                        Vec::new()
                    }
                }
            },
        );
    }

    // ------------------------------------------------------------------------ the meter

    /// The state of the open Secret form that a measure is for (R63).
    pub fn measure_target(&self) -> Option<MeasureTarget> {
        let (_, form) = self.secret_form()?;
        Some(MeasureTarget {
            form,
            change: self.secret.changes,
        })
    }

    /// Tests only (R80): the pending measure timer, if one waits.
    pub fn measure_timer_probe(&self) -> Option<SlowTimerProbe> {
        self.secret.timer.clone().map(SlowTimerProbe)
    }

    /// `Followup::MeasureSecret`: the measure of the open Secret form, `Timing::measure_debounce`
    /// after this change, the last one so far; the timer of an earlier change is aborted. The
    /// sleep is built inside the async block, on a runtime worker.
    pub(super) fn measure_later(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let mut c = Self::guard(this);
        c.secret.abort_timer();
        let Some(target) = c.measure_target() else {
            return;
        };
        let after = c.timing.measure_debounce;
        let ctl = Arc::downgrade(this);
        let then = rt.clone();
        let timer =
            rt.spawn_ui_abortable(async move { tokio::time::sleep(after).await }, move |()| {
                if let Some(ctl) = ctl.upgrade() {
                    Self::measure_now(&ctl, &then, target);
                }
            });
        c.secret.timer = Some(timer);
    }

    /// The timer of `target` fired: the measure runs on the blocking pool, unless the form
    /// changed since (a newer timer then runs).
    fn measure_now(this: &Arc<Mutex<Self>>, rt: &RtHandle, target: MeasureTarget) {
        let (core, vault, entry, folder, body) = {
            let mut c = Self::guard(this);
            if c.measure_target() != Some(target) {
                return;
            }
            c.secret.timer = None;
            c.secret.measures += 1;
            let Some(form) = c.ui.edit.as_ref() else {
                return;
            };
            let KindForm::Secret(secret) = &form.kind else {
                return;
            };
            (
                c.node.core().clone(),
                form.vault,
                form.entry,
                (form.folder, form.folder_picked),
                secret.body(),
            )
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || measure(&core, vault, entry, folder, body),
            move |c, result| c.apply_measure(target, result),
        );
    }

    /// The result of a measure of `target` (R63): the size and the messages, only for the
    /// current state of the form. Public so that a test can give it a stale result.
    pub fn apply_measure(&mut self, target: MeasureTarget, result: Result<usize>) -> Vec<Followup> {
        if self.measure_target() != Some(target) {
            return Vec::new();
        }
        match result {
            Ok(size) => {
                if let Some(form) = self.secret_form_mut() {
                    form.size = size;
                    form.check();
                }
            }
            // `Locked`: its event shows the lock screen. `NotFound`: the item was deleted
            // elsewhere; its Save says so (R57). Neither is logged at each change.
            Err(Error::Locked | Error::NotFound) => {}
            Err(e) => eprintln!("p2pass-desktop: could not measure an item: {e}"),
        }
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str) -> SecretFieldForm {
        SecretFieldForm {
            name: name.into(),
            value: FieldValueForm::Text(Zeroizing::default()),
            concealed: false,
        }
    }

    #[test]
    fn messages_follow_the_names_and_the_size() {
        let mut form = SecretForm {
            fields: vec![field(""), field("a"), field("a"), field(&"n".repeat(129))],
            size: 65_537,
            ..SecretForm::default()
        };
        form.check();
        assert_eq!(
            form.errors,
            [
                EMPTY_NAME,
                DUPLICATE_NAME,
                LONG_NAME,
                "This item is too large (65,537 of 65,536 bytes)."
            ]
        );
        form.fields = vec![field(&"n".repeat(128)), field("A"), field("a")];
        form.size = 65_536;
        form.check();
        assert!(form.errors.is_empty());
        assert_eq!(form.size_text(), "65,536 of 65,536 bytes");
        assert_eq!(FIELD_NAME_LIMIT, 128, "LONG_NAME says 128");
        assert_eq!(RECORD_LIMIT, 65_536, "FILE_TOO_LARGE says 65,536");
    }

    #[test]
    fn one_byte_is_singular() {
        assert_eq!(bytes_text(0), "0 bytes");
        assert_eq!(bytes_text(1), "1 byte");
        assert_eq!(bytes_text(2), "2 bytes");
        assert_eq!(bytes_text(20_480), "20,480 bytes");
    }

    #[test]
    fn a_file_label_is_the_last_part_only() {
        assert_eq!(file_label(Path::new("/Users/me/keys/id.p12")), "id.p12");
        assert_eq!(file_label(Path::new("/")), "the file");
    }
}
