//! The clipboard of the controller's Copy action (Task 6, SQ15). The app writes the macOS
//! pasteboard with arboard; the tests use a memory slot, so no test touches the system
//! clipboard. Nothing here knows when to clear: the controller decides (90 s, lock, R17).
//!
//! R52: a copy is marked concealed (arboard's `exclude_from_history` adds the type
//! `org.nspasteboard.ConcealedType`), which clipboard managers honour by keeping it out of their
//! history. arboard 3.7 has no `org.nspasteboard.TransientType`.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arboard::SetExtApple;
use zeroize::Zeroizing;

/// Where a copy goes.
pub enum Clipboard {
    /// The macOS general pasteboard, opened for each call (`arboard::Clipboard::new` only looks
    /// the pasteboard up), so the controller holds no AppKit object.
    Arboard,
    /// A slot in memory (tests): the clone a test keeps sees every write.
    Memory(MemoryClipboard),
}

/// A clipboard in memory. Clones share one slot, and its failure switches: a test makes the
/// controller's next reads or clears fail (R55), as a pasteboard error would.
#[derive(Clone, Default)]
pub struct MemoryClipboard {
    slot: Arc<Mutex<Option<String>>>,
    read_failures: Arc<AtomicU32>,
    clear_failures: Arc<AtomicU32>,
}

impl MemoryClipboard {
    /// What the slot holds; `None` when it is empty. A test's look: no failure switch applies.
    pub fn text(&self) -> Option<String> {
        self.slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts `text` there, as another app or the user would.
    pub fn set_text(&self, text: &str) {
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(text.to_owned());
    }

    /// The next `n` reads through [`Clipboard::text`] fail.
    pub fn fail_reads(&self, n: u32) {
        self.read_failures.store(n, Ordering::SeqCst);
    }

    /// The next `n` clears through [`Clipboard::clear`] fail (the content stays).
    pub fn fail_clears(&self, n: u32) {
        self.clear_failures.store(n, Ordering::SeqCst);
    }

    /// Uses up one failure of `switch`, if one is left.
    fn fails(switch: &AtomicU32) -> bool {
        switch
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }

    fn clear(&self) {
        *self.slot.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

impl Clipboard {
    /// Replaces the clipboard's content with `text`, marked concealed (R52). The error text names
    /// no content.
    pub fn set_text(&mut self, text: &str) -> Result<(), String> {
        match self {
            Clipboard::Arboard => arboard::Clipboard::new()
                .and_then(|mut c| c.set().exclude_from_history().text(text))
                .map_err(|e| e.to_string()),
            Clipboard::Memory(slot) => {
                slot.set_text(text);
                Ok(())
            }
        }
    }

    /// The text on the clipboard now (wiped when dropped): `Ok(None)` when it holds no text, an
    /// error when it could not be read (R55: not the same as other content). The error text names
    /// no content.
    pub fn text(&mut self) -> Result<Option<Zeroizing<String>>, String> {
        match self {
            Clipboard::Arboard => {
                let read = arboard::Clipboard::new().and_then(|mut c| c.get_text());
                match read {
                    Ok(text) => Ok(Some(Zeroizing::new(text))),
                    Err(arboard::Error::ContentNotAvailable) => Ok(None),
                    Err(e) => Err(e.to_string()),
                }
            }
            Clipboard::Memory(slot) => {
                if MemoryClipboard::fails(&slot.read_failures) {
                    return Err("the memory clipboard failed a read".into());
                }
                Ok(slot.text().map(Zeroizing::new))
            }
        }
    }

    /// Empties the clipboard.
    pub fn clear(&mut self) -> Result<(), String> {
        match self {
            Clipboard::Arboard => arboard::Clipboard::new()
                .and_then(|mut c| c.clear())
                .map_err(|e| e.to_string()),
            Clipboard::Memory(slot) => {
                if MemoryClipboard::fails(&slot.clear_failures) {
                    return Err("the memory clipboard failed a clear".into());
                }
                slot.clear();
                Ok(())
            }
        }
    }
}
