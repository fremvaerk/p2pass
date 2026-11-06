//! The edit forms: new item, edit, save and cancel; the password generator.
//!
//! Saves. The fields of an open form live in the window while the user types; Save hands them
//! over (`save_edit`). The title limit (512 bytes, §4.3) is checked before any core call. A new
//! item is `Entry::new(body)` in the form's folder; an edit reads the item again and replaces its
//! body (a passkey: only `rp_name` and `user_name`, SQ12), so the id and `created_at` stay as
//! stored; the folder changes only when the user picks one in the Folder picker (R70).

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::detail::EntryDetail;
use super::entries::{DELETED, write_error};
use super::secret::SecretForm;
use super::{
    AppController, CardForm, EditForm, Followup, IdentityForm, KindForm, LoginForm, PasskeyForm,
    SshKeyForm,
};
use crate::core_api::{
    Card, Core, Entry, EntryBody, EntryId, Error, FolderFilter, Identity, Kind, Login, Mode,
    NAME_LIMIT, Result, SshKey, Transport, VaultId, generate,
};
use crate::runtime::RtHandle;

/// The kinds of the new-item menu. No passkey: a browser makes those (SQ12, phase 2).
pub const NEW_ITEM_KINDS: [Kind; 5] = [
    Kind::Login,
    Kind::Card,
    Kind::Identity,
    Kind::SshKey,
    Kind::Secret,
];

const OWN_FORK: &str =
    "Changes saved on this Mac do not sync while its device identity is in use on two computers.";

/// R57: the item of an edit form changed, or was deleted, after the form was filled.
const CHANGED: &str = "This item changed on another device. Cancel, then edit it again.";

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

pub(super) fn can_edit(kind: Kind) -> bool {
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
        // R184 (R85): any other refusal: a fixed text, the reason to stderr.
        e => {
            eprintln!("p2pass-desktop: could not generate a password: {e}");
            "Could not generate a password. Try again.".into()
        }
    }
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
}

#[cfg(test)]
mod tests {
    use super::super::entries::BEHIND;
    use super::*;

    #[test]
    fn urls_one_per_line() {
        assert_eq!(
            urls_of(" a \r\n\n b\n  \n"),
            ["a".to_owned(), "b".to_owned()]
        );
        assert!(urls_of("").is_empty());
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
}
