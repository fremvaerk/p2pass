//! The clipboard flow of the controller: Copy, its clear timer and the clear on lock or quit.
//!
//! Copy (SQ15, R17, R49). In the completion of the read, on the UI thread, the value goes to the
//! clipboard and the copy gets a number (`clipboard_copies`). Its clear timer
//! (`Followup::ClipboardTimer`) is a plain `spawn_ui`, not epoch-guarded, so no new session
//! cancels it. When it fires it clears the clipboard only if no newer copy came and the clipboard
//! still holds the copied text; `new_session()` clears at once, with no number check, under the
//! same content condition. The controller keeps a keyed digest of the copied text, not the text.

use std::hash::BuildHasher;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

use super::detail::{PREVIOUS_PASSWORD, field_value};
use super::entries::unix_now;
use super::{AppController, Followup};
use crate::core_api::{Entry, EntryId, Result, Transport, VaultId};
use crate::platform::clipboard::Clipboard;
use crate::runtime::RtHandle;

/// R55: the tries of a clipboard clear whose read or clear fails (the first, and 2 retries).
const CLEAR_TRIES: u32 = 3;

impl<T: Transport> AppController<T> {
    /// Tests only: a memory clipboard (the app keeps arboard).
    pub fn set_clipboard(&mut self, clipboard: Clipboard) {
        self.clipboard = clipboard;
    }

    /// "Copy" on a row: the item is read again; in the completion the value goes to the
    /// clipboard, and its clear timer starts (SQ15, R17). The previous password is read again
    /// with `read_previous`.
    pub fn copy(this: &Arc<Mutex<Self>>, rt: &RtHandle, field: &str) {
        let (target, generation) = {
            let c = Self::guard(this);
            (c.row_target(field, |r| r.copyable), c.ui.action_generation)
        };
        let Some((vault, entry)) = target else {
            return;
        };
        if field == PREVIOUS_PASSWORD {
            Self::read_previous(this, rt, vault, entry, move |c, value| {
                c.apply_copied(generation, vault, entry, value)
            });
            return;
        }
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
        let value = result.map(|read| field_value(&read.body, field, unix_now()));
        self.apply_copied(generation, vault, entry, value)
    }

    /// The value that a Copy read (none: the item has no such value now): the clipboard write
    /// only for a current result (R53, R13).
    fn apply_copied(
        &mut self,
        generation: u64,
        vault: VaultId,
        entry: EntryId,
        value: Result<Option<Zeroizing<String>>>,
    ) -> Vec<Followup> {
        if !self.action_is_current(generation, vault, entry) {
            return Vec::new();
        }
        match value {
            Ok(Some(value)) => self.write_clipboard(&value),
            Ok(None) => Vec::new(),
            Err(e) => self.read_failed(e),
        }
    }

    /// On the UI thread: the clipboard write, its number, and the followup of its timer. Task 9's
    /// invite code goes through here too.
    pub(super) fn write_clipboard(&mut self, value: &str) -> Vec<Followup> {
        if let Err(e) = self.clipboard.set_text(value) {
            // R184 (R85): the pasteboard's reason goes to stderr only.
            eprintln!("p2pass-desktop: could not copy: {e}");
            self.ui.toast = Some("Could not copy. Try again.".into());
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
    /// paths of `main` call it before the runtime stops. The idle check's record goes too.
    pub fn prepare_quit(&mut self) {
        self.clear_clipboard_if_unchanged(None);
        self.clear_idle_record();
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
}
