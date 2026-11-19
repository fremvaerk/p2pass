//! Connected apps (browser extension design 2026-11-19 §7.1, §8): the pairing dialog of a browser
//! and "Open in p2pass". The connected-app server (`crate::connect`) calls in through the bridge
//! (`bridge/connect.rs`), on the UI thread.
//!
//! The pairing dialog is a [`Modal::Pairing`]: behind the join requests (R104: they stay in front
//! of everything), in front of the other modals; it shows only while it is the front one, and an
//! answer goes only to the dialog that shows. Its [`PairingReply`] waits in
//! `AppController::pairing`, never in the modal (a modal is `Clone`). The reply goes with its
//! modal: a lock or an event lag (`clear_entry_state`), the server's close (`close_pairing`), a
//! new pairing in its place, or an open on another page than the main window drop it without an
//! answer, which the server takes as Don't Allow. No vault is ticked at the start (design §8).
//!
//! The browser's label is the browser's text: up to 64 UTF-8 bytes of anything. The dialog shows
//! it without control, bidi and other format characters and without white space at its ends
//! ([`shown_label`]); with nothing left, the default name "Chrome".

use std::collections::BTreeSet;
use std::time::Instant;

use super::vaults::{RowKey, vault_label};
use super::{AppController, Followup, Modal, Page};
use crate::connect::{PairingId, PairingReply};
use crate::core_api::{EntryId, Transport, VaultId};

/// The title of the pairing dialog (design §8).
const PAIRING_TITLE: &str = "Connect Chrome?";
/// The name the dialog shows for a label with nothing left to show (the popup's default name).
const DEFAULT_LABEL: &str = "Chrome";

/// The pairing dialog as the window shows it: the vaults in sidebar order, each with its name
/// and whether it is ticked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PairingVm {
    pub title: String,
    pub text: String,
    pub vaults: Vec<(VaultId, String, bool)>,
}

/// The sentence of the dialog for the browser `label` (design §8).
fn pairing_text(label: &str) -> String {
    format!(
        "Chrome ({}) wants to connect to p2pass.",
        shown_label(label)
    )
}

/// `label` as the dialog shows it: without the characters of [`is_hidden`], then without white
/// space at its ends; [`DEFAULT_LABEL`] when nothing is left.
fn shown_label(label: &str) -> String {
    let kept: String = label.chars().filter(|&c| !is_hidden(c)).collect();
    match kept.trim() {
        "" => DEFAULT_LABEL.to_owned(),
        text => text.to_owned(),
    }
}

/// A character that the label must not bring into the window: a control character (Unicode Cc:
/// U+0000–U+001F, U+007F–U+009F), a format character (Unicode Cf: the bidi marks, embeddings,
/// overrides and isolates, the zero-width characters, the byte order mark, the tags and the
/// others below), or the line and paragraph separators (U+2028, U+2029). The Cf list is that of
/// Unicode 16.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Soft hyphen.
            '\u{00AD}'
            // Arabic number signs, the Arabic letter mark, the end of ayah, the Syriac
            // abbreviation mark, the Arabic marks above.
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            // Mongolian vowel separator.
            | '\u{180E}'
            // Zero width space, non-joiner, joiner; left-to-right and right-to-left marks.
            | '\u{200B}'..='\u{200F}'
            // Line and paragraph separators (Zl, Zp).
            | '\u{2028}'..='\u{2029}'
            // Bidi embeddings and overrides (LRE, RLE, PDF, LRO, RLO).
            | '\u{202A}'..='\u{202E}'
            // Word joiner, invisible operators, bidi isolates (LRI, RLI, FSI, PDI), the
            // deprecated format characters.
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            // Byte order mark (zero width no-break space).
            | '\u{FEFF}'
            // Interlinear annotation.
            | '\u{FFF9}'..='\u{FFFB}'
            // Kaithi number signs.
            | '\u{110BD}'
            | '\u{110CD}'
            // Egyptian hieroglyph format controls.
            | '\u{13430}'..='\u{1343F}'
            // Shorthand format controls.
            | '\u{1BCA0}'..='\u{1BCA3}'
            // Musical symbol beam and slur controls.
            | '\u{1D173}'..='\u{1D17A}'
            // Language tag and the tag characters.
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
        )
}

impl<T: Transport> AppController<T> {
    /// The server asks the user (`ConnectUi::ask_pairing`): the dialog of `id` for the browser
    /// `label`, nothing ticked, behind the join requests and in front of the other modals. It
    /// replaces a pairing dialog that is still there (the server's close of an older dialog can
    /// come after the next one), whose reply goes without an answer. Off the main window (a lock
    /// came after the server's check) no dialog opens, and `reply` goes without an answer. The
    /// bridge then brings the window forward.
    pub fn open_pairing(
        &mut self,
        id: PairingId,
        label: String,
        reply: PairingReply,
    ) -> Vec<Followup> {
        if self.ui.page != Page::Main {
            return Vec::new();
        }
        self.remove_pairing();
        let at = self
            .ui
            .modals
            .iter()
            .rposition(|m| matches!(m, Modal::JoinConfirm { .. }))
            .map_or(0, |i| i + 1);
        self.ui.modals.insert(
            at,
            Modal::Pairing {
                id,
                label,
                ticked: BTreeSet::new(),
            },
        );
        self.pairing = Some((id, reply));
        Vec::new()
    }

    /// A click on the check box of `vault` in the dialog that shows: ticked becomes unticked and
    /// the other way. A vault that the window does not list changes nothing.
    pub fn toggle_pairing_vault(&mut self, vault: VaultId) {
        if !self.ui.vaults.iter().any(|v| v.summary.id == vault) {
            return;
        }
        if let Some(Modal::Pairing { ticked, .. }) = self.ui.modals.front_mut()
            && !ticked.remove(&vault)
        {
            ticked.insert(vault);
        }
    }

    /// "Allow" (`allow`) or "Don't Allow" (also Escape) on the dialog that shows: the answer goes
    /// to the server, with the ticked vaults that the window still lists, and the dialog goes.
    /// With no pairing dialog in front, nothing happens.
    pub fn answer_pairing(&mut self, allow: bool) {
        let Some(Modal::Pairing { id, ticked, .. }) = self.ui.modals.front() else {
            return;
        };
        let id = *id;
        let vaults: Vec<VaultId> = ticked
            .iter()
            .copied()
            .filter(|v| self.ui.vaults.iter().any(|view| view.summary.id == *v))
            .collect();
        self.ui.modals.pop_front();
        self.note_front(Instant::now());
        // The reply goes with its modal; it is always this dialog's.
        if let Some((open, reply)) = self.pairing.take()
            && open == id
        {
            if allow {
                reply.allow(vaults);
            } else {
                reply.deny();
            }
        }
    }

    /// The server closes the dialog `id` (its time ran out, the browser's connection closed or it
    /// cancelled): it goes, and its reply with it, without an answer. Another id changes nothing.
    pub fn close_pairing(&mut self, id: PairingId) {
        let open = self
            .ui
            .modals
            .iter()
            .any(|m| matches!(m, Modal::Pairing { id: shown, .. } if *shown == id));
        if open || self.pairing.as_ref().is_some_and(|(p, _)| *p == id) {
            self.remove_pairing();
        }
    }

    /// The pairing dialog, its reply too, goes without an answer.
    fn remove_pairing(&mut self) {
        self.ui
            .modals
            .retain(|m| !matches!(m, Modal::Pairing { .. }));
        self.note_front(Instant::now());
        self.pairing = None;
    }

    /// The pairing dialog, while it is the front modal: the title, the sentence with the cleaned
    /// label, and every vault of the window in sidebar order with its tick.
    pub fn pairing_vm(&self) -> Option<PairingVm> {
        let Some(Modal::Pairing { label, ticked, .. }) = self.ui.modals.front() else {
            return None;
        };
        Some(PairingVm {
            title: PAIRING_TITLE.into(),
            text: pairing_text(label),
            vaults: self
                .ui
                .vaults
                .iter()
                .map(|v| {
                    let id = v.summary.id;
                    (id, vault_label(&v.summary.name), ticked.contains(&id))
                })
                .collect(),
        })
    }

    /// "Open in p2pass" (`OpenEntry`, design §8): `entry` is selected in `vault`, as a click in
    /// the list does. The list shows the whole vault: the search and the kind filter go, so the
    /// row shows. Only on the main window; the bridge then brings the window forward.
    pub fn open_entry(&mut self, vault: VaultId, entry: EntryId) -> Vec<Followup> {
        if self.ui.page != Page::Main {
            return Vec::new();
        }
        let mut followups = self.select(RowKey::Vault(vault));
        self.ui.selected_kind = None;
        self.show_entry(vault, entry);
        followups.push(Followup::LoadDetail);
        followups
    }
}

#[cfg(test)]
mod tests {
    use super::{is_hidden, shown_label};

    /// Every code point that the Task 5 carry-forward names is hidden; letters, digits, emoji,
    /// right-to-left letters and the ordinary spaces are not.
    #[test]
    fn the_named_code_points_are_hidden() {
        let named = (0x00..=0x1F)
            .chain(0x7F..=0x9F)
            .chain([0x200E, 0x200F, 0x061C])
            .chain(0x202A..=0x202E)
            .chain(0x2066..=0x2069);
        for code in named {
            let c = char::from_u32(code).unwrap();
            assert!(is_hidden(c), "U+{code:04X}");
        }
        for c in [
            'a', 'Z', '7', 'ü', '💻', 'ע', ' ', '\u{00A0}', '\u{3000}', '\u{FE0F}',
        ] {
            assert!(!is_hidden(c), "{c:?}");
        }
    }

    #[test]
    fn white_space_at_the_ends_goes_and_an_empty_label_is_the_default() {
        assert_eq!(shown_label("\u{3000} Work laptop \u{00A0}"), "Work laptop");
        assert_eq!(shown_label("a  b"), "a  b");
        assert_eq!(shown_label(" \u{200B} "), "Chrome");
    }
}
