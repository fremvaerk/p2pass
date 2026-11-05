//! The clipboard of the controller's Copy action (Task 6, SQ15). The app writes the macOS
//! pasteboard with arboard; the tests use a memory slot, so no test touches the system
//! clipboard. Nothing here knows when to clear: the controller decides (90 s, lock, R17).
//!
//! R52: a copy is marked concealed (arboard's `exclude_from_history` adds the type
//! `org.nspasteboard.ConcealedType`), which clipboard managers honour by keeping it out of their
//! history. arboard 3.7 has no `org.nspasteboard.TransientType`.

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

/// A clipboard in memory. Clones share one slot.
#[derive(Clone, Default)]
pub struct MemoryClipboard(Arc<Mutex<Option<String>>>);

impl MemoryClipboard {
    /// What the slot holds; `None` when it is empty.
    pub fn text(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts `text` there, as another app or the user would.
    pub fn set_text(&self, text: &str) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(text.to_owned());
    }

    fn clear(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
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

    /// The text on the clipboard now, if any (wiped when dropped).
    pub fn text(&mut self) -> Option<Zeroizing<String>> {
        match self {
            Clipboard::Arboard => arboard::Clipboard::new()
                .and_then(|mut c| c.get_text())
                .ok()
                .map(Zeroizing::new),
            Clipboard::Memory(slot) => slot.text().map(Zeroizing::new),
        }
    }

    /// Empties the clipboard.
    pub fn clear(&mut self) -> Result<(), String> {
        match self {
            Clipboard::Arboard => arboard::Clipboard::new()
                .and_then(|mut c| c.clear())
                .map_err(|e| e.to_string()),
            Clipboard::Memory(slot) => {
                slot.clear();
                Ok(())
            }
        }
    }
}
