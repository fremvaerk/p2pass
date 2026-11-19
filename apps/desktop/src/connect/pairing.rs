//! Pairing (design 2026-11-19 §7.1). A `Pair` asks the user through
//! [`ConnectUi::ask_pairing`](super::ConnectUi::ask_pairing); one dialog is open at a time. The
//! wait ends with the user's answer, the close of the connection, a `Cancel` or
//! [`PAIRING_TIMEOUT`]; in the last three the server closes the dialog and no client is made.
//! After Allow the client is made only if the connection is still open, and it is removed again
//! when its `Paired` answer is not written: nobody else has its token.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::oneshot;

use super::PAIRING_TIMEOUT;
use super::proto::{Answer, Token};
use super::server::{Conn, Shared, Ticket, blocking};
use crate::core_api::{ClientKind, Error, LockState, VaultId};

/// The id of one pairing dialog.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PairingId(pub u64);

/// The user's answer to one pairing dialog: the vaults the browser may use, or no. A reply
/// whose request is gone (the connection closed, the time ran out) does nothing; a reply that is
/// dropped without an answer counts as Don't Allow.
pub struct PairingReply {
    tx: oneshot::Sender<Option<Vec<VaultId>>>,
}

impl PairingReply {
    /// Allow, with the ticked vaults (none is allowed).
    pub fn allow(self, vaults: Vec<VaultId>) {
        let _ = self.tx.send(Some(vaults));
    }

    /// Don't Allow.
    pub fn deny(self) {
        let _ = self.tx.send(None);
    }

    /// A reply and the receiver of its answer: `Some(vaults)` for Allow, `None` for Don't
    /// Allow, an error when the reply is dropped (ruling R1, for the controller tests).
    #[cfg(feature = "test-seams")]
    pub fn for_test() -> (PairingReply, oneshot::Receiver<Option<Vec<VaultId>>>) {
        let (tx, rx) = oneshot::channel();
        (PairingReply { tx }, rx)
    }
}

impl fmt::Debug for PairingReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingReply(..)")
    }
}

/// The one pairing dialog that may be open, over all connections.
#[derive(Default)]
pub(super) struct Desk {
    open: Mutex<Option<PairingId>>,
    last: AtomicU64,
}

impl Desk {
    /// A new dialog id, or `None` while a dialog is open.
    fn take(&self) -> Option<PairingId> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if open.is_some() {
            return None;
        }
        let id = PairingId(self.last.fetch_add(1, Ordering::Relaxed) + 1);
        *open = Some(id);
        Some(id)
    }

    fn release(&self, id: PairingId) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if *open == Some(id) {
            *open = None;
        }
    }
}

/// The open dialog of one `Pair`. The drop frees the desk and, unless the user answered, closes
/// the dialog: the time ran out, the connection closed, a `Cancel`, the server stopped (an
/// aborted task drops it too).
struct Dialog {
    shared: Arc<Shared>,
    id: PairingId,
    answered: bool,
}

impl Drop for Dialog {
    fn drop(&mut self) {
        self.shared.desk.release(self.id);
        if !self.answered {
            self.shared.ui.close_pairing(self.id);
        }
    }
}

/// How the wait for the user ended.
enum Outcome {
    Allow(Vec<VaultId>),
    Deny,
    /// The connection closes: no answer.
    Gone,
}

/// The `Pair` request of `ticket`, with a checked label. A `Cancel` aborts this task: the
/// dialog guard closes the dialog.
pub(super) async fn pair(shared: Arc<Shared>, conn: Arc<Conn>, ticket: Ticket, label: String) {
    let request_id = ticket.request_id;
    let state = blocking(&shared.core, |core| core.lock_state()).await;
    if state != Some(LockState::Unlocked) {
        conn.answer(ticket, Answer::Locked { request_id });
        return;
    }
    let Some(id) = shared.desk.take() else {
        conn.answer(ticket, Answer::Busy { request_id });
        return;
    };
    let mut dialog = Dialog {
        shared: Arc::clone(&shared),
        id,
        answered: false,
    };
    let (tx, reply) = oneshot::channel();
    shared
        .ui
        .ask_pairing(id, label.clone(), PairingReply { tx });
    let outcome = tokio::select! {
        reply = reply => match reply {
            Ok(Some(vaults)) => {
                dialog.answered = true;
                Outcome::Allow(vaults)
            }
            Ok(None) => {
                dialog.answered = true;
                Outcome::Deny
            }
            // The UI dropped the reply: the dialog is gone.
            Err(_) => Outcome::Deny,
        },
        () = conn.closing() => Outcome::Gone,
        () = tokio::time::sleep(PAIRING_TIMEOUT) => Outcome::Deny,
    };
    // The dialog closes before the answer goes out.
    drop(dialog);
    match outcome {
        Outcome::Deny => {
            conn.answer(ticket, Answer::Denied { request_id });
        }
        Outcome::Gone => {}
        // Not tied to the connection's tasks: a close or a `Cancel` while `create` runs must
        // not leave a client behind.
        Outcome::Allow(vaults) => {
            tokio::spawn(finish(shared, conn, ticket, label, vaults));
        }
    }
}

/// After Allow: makes the client and answers `Paired`; removes the client again when the
/// answer is not written.
async fn finish(
    shared: Arc<Shared>,
    conn: Arc<Conn>,
    ticket: Ticket,
    label: String,
    vaults: Vec<VaultId>,
) {
    let request_id = ticket.request_id;
    if !conn.is_waiting(ticket) {
        return;
    }
    let seen = shared.clients_seen();
    let set: BTreeSet<VaultId> = vaults.iter().copied().collect();
    let created = blocking(&shared.core, move |core| {
        core.clients().create(ClientKind::Browser, &label, &vaults)
    })
    .await;
    let (client, token) = match created {
        Some(Ok(made)) => made,
        Some(Err(Error::Locked)) => {
            conn.answer(ticket, Answer::Locked { request_id });
            return;
        }
        Some(Err(e)) => {
            eprintln!("p2pass-desktop: connected apps: could not add the browser: {e}");
            conn.answer(ticket, Answer::Denied { request_id });
            return;
        }
        None => {
            eprintln!("p2pass-desktop: connected apps: adding the browser panicked");
            conn.answer(ticket, Answer::Denied { request_id });
            return;
        }
    };
    let written = conn.answer_written(
        ticket,
        Answer::Paired {
            request_id,
            client_id: client,
            token: Token(token),
        },
    );
    let written = match written {
        Some(rx) => rx.await.is_ok(),
        None => false,
    };
    if written {
        // A connection without a client now speaks for the new one: its pushes come here. A
        // connection that has a client keeps it; the new token works on a new connection.
        shared.bind(&conn, client, set, seen);
        return;
    }
    let removed = blocking(&shared.core, move |core| core.clients().remove(client)).await;
    match removed {
        // `NotFound`: the user removed it already.
        Some(Ok(()) | Err(Error::NotFound)) => {}
        Some(Err(e)) => {
            eprintln!(
                "p2pass-desktop: connected apps: could not remove an unconfirmed browser: {e}"
            );
        }
        None => {
            eprintln!("p2pass-desktop: connected apps: removing an unconfirmed browser panicked")
        }
    }
}
