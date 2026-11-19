//! The answers to the requests with a token (design 2026-11-19 §4.2, §5, §6.2, §7.3, §7.4):
//! `ShowApp`, `Status` and the entry messages. [`answer`] runs the server's token check first;
//! then a [`Handler`] has the client.
//!
//! A handler parses the origin of its request (`Origin::parse`; one that does not parse is
//! `Refused`), runs its core call on the blocking pool and turns a `ConnectedError` into its
//! answer (a core error is `NotFound`, and logged).
//!
//! **Answers check again** (§4.2). An answer with vault data (`Status`, `Matches`, `Credential`,
//! `SearchResults`, `LoginCheck`) is checked again in the blocking call that read it: the
//! client still exists, it still has each vault of the answer, and the core is unlocked. Else
//! the answer is `Unpaired`, `NotFound` or `Locked`, and the data is dropped. For `Status` it is
//! `Unpaired` or the locked answer, and after a change of the vault set the answer keeps only
//! the vaults still in the set (the `AclChanged` push makes the browser ask again). Then the
//! answer goes into the queue only if no push that can make its data stale (`Locked`,
//! `AclChanged`, `Unpaired`) was queued for the connection since the handler read the count
//! before that check (`Conn::answer_fresh` compares under the lock of the push's own queue
//! step). After such a push the answer is checked again, at most [`FINAL_CHECKS`] times in all.
//! Thus no data goes out after such a push unless a check that started after it passed.
//!
//! The writes (`Saved`, `Updated`) and `Done` are not checked again: core checks a write in its
//! own transaction, and a written record stays written after a lock.
//!
//! Log lines name the call and the core error, never a value of the request.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::SEARCH_LIMIT;
use super::proto::{self, Answer, Item, LoginStatus, Request, VaultRow};
use super::server::{Conn, Shared, Ticket, authorize, blocking};
use crate::core_api::{
    ClientId, ClientKind, ConnectedError, Core, EntryId, HexSecret, LockState, LoginItem,
    MAX_FRAME, Origin, VaultId,
};

/// The most final checks of one answer with vault data. A push that can make its data stale
/// before its queue step costs one more; after the last one the answer is `NotFound`.
const FINAL_CHECKS: usize = 4;

/// Answers `req`, but not a `Pair` (it answers on its own). A `Cancel` gets no answer, and a
/// failed token check answered already.
pub(super) async fn answer(shared: &Arc<Shared>, conn: &Arc<Conn>, req: Request, ticket: Ticket) {
    if let Some(reply) = reply(shared, conn, req, ticket).await {
        send(shared, conn, ticket, reply).await;
    }
}

/// The reply to `req`; `None` when there is nothing to send.
async fn reply(
    shared: &Arc<Shared>,
    conn: &Arc<Conn>,
    req: Request,
    ticket: Ticket,
) -> Option<Reply> {
    let request_id = ticket.request_id;
    // The token check, then the handler of the client.
    let handler = |token| async move {
        let client = authorize(shared, conn, ticket, token).await?;
        Some(Handler {
            shared,
            conn,
            request_id,
            client: client.id,
        })
    };
    Some(match req {
        Request::Pair { .. } | Request::Cancel { .. } => return None,
        Request::ShowApp { token, .. } => {
            if let Some(token) = token {
                handler(token).await?;
            }
            shared.ui.show_app();
            Reply::Plain(Answer::Done { request_id })
        }
        Request::Status { token, .. } => handler(token).await?.status().await,
        Request::ListMatching { token, origin, .. } => {
            handler(token).await?.list_matching(origin).await
        }
        Request::GetCredential {
            token,
            vault_id,
            entry_id,
            origin,
            ..
        } => {
            let handler = handler(token).await?;
            handler.credential(vault_id, entry_id, origin).await
        }
        Request::PopupSearch { token, query, .. } => handler(token).await?.search(query).await,
        Request::CheckLogin {
            token,
            origin,
            username,
            password,
            current_password,
            ..
        } => {
            let handler = handler(token).await?;
            handler
                .check_login(origin, username, password, current_password)
                .await
        }
        Request::SaveCredential {
            token,
            origin,
            vault_id,
            username,
            password,
            ..
        } => {
            let handler = handler(token).await?;
            Reply::Plain(handler.save(origin, vault_id, username, password).await)
        }
        Request::UpdatePassword {
            token,
            vault_id,
            entry_id,
            origin,
            username,
            password,
            ..
        } => {
            let handler = handler(token).await?;
            let entry = (vault_id, entry_id);
            let answer = handler
                .update_password(entry, origin, username, password)
                .await;
            Reply::Plain(answer)
        }
        Request::OpenEntry {
            token,
            vault_id,
            entry_id,
            ..
        } => Reply::Plain(handler(token).await?.open_entry(vault_id, entry_id).await),
    })
}

/// What a handler sends.
enum Reply {
    /// An answer with no vault data, also one that replaces an answer with data.
    Plain(Answer),
    /// An answer with vault data that passed its final check.
    Data(Fresh),
}

/// An answer with vault data that passed its final check, and what its queue step needs.
struct Fresh {
    answer: Answer,
    request_id: u64,
    client: ClientId,
    /// The vaults of the answer.
    vaults: BTreeSet<VaultId>,
    /// [`Conn::stale_pushes`] before the final check.
    seen: u64,
}

/// Sends `reply`. An answer with vault data goes into the queue only if no push that can make
/// its data stale came after its final check ([`Conn::answer_fresh`]); after such a push it is
/// checked again on the blocking pool, at most [`FINAL_CHECKS`] times in all.
async fn send(shared: &Shared, conn: &Conn, ticket: Ticket, mut reply: Reply) {
    #[cfg(feature = "test-seams")]
    if matches!(reply, Reply::Data(_))
        && let Some(hook) = shared.hooks.take_after_final_check()
    {
        blocking(&shared.core, hook).await;
    }
    let mut checks = 1;
    loop {
        let mut fresh = match reply {
            Reply::Plain(answer) => {
                conn.answer(ticket, answer);
                return;
            }
            Reply::Data(fresh) => fresh,
        };
        match conn.answer_fresh(ticket, fresh.answer, fresh.seen) {
            Ok(_) => return,
            Err(answer) => fresh.answer = answer,
        }
        if checks == FINAL_CHECKS {
            eprintln!("p2pass-desktop: connected apps: the state changed at each check; no data");
            conn.answer(
                ticket,
                Answer::NotFound {
                    request_id: fresh.request_id,
                },
            );
            return;
        }
        // A push that can make the data stale came after the check: check again.
        checks += 1;
        fresh.seen = conn.stale_pushes();
        let (client, vaults) = (fresh.client, fresh.vaults.clone());
        reply = match blocking(&shared.core, move |core| check_again(core, client, &vaults)).await {
            Some(check) => settle(fresh, check),
            None => {
                eprintln!(
                    "p2pass-desktop: connected apps: could not check a client again: it panicked"
                );
                Reply::Plain(Answer::NotFound {
                    request_id: fresh.request_id,
                })
            }
        };
    }
}

/// What the read of an answer with vault data gives: the answer and its vaults.
type Read = Result<(Answer, BTreeSet<VaultId>), ConnectedError>;

/// The handler of one request with a good token.
struct Handler<'a> {
    shared: &'a Shared,
    conn: &'a Conn,
    request_id: u64,
    client: ClientId,
}

/// What the final check of an answer found.
enum Check {
    /// The client has each vault of the answer, and the core is unlocked.
    Fresh,
    /// The client is gone.
    Unpaired,
    Locked,
    /// A vault of the answer is no longer in the client's set; this is the set now.
    Revoked(BTreeSet<VaultId>),
    /// The client could not be read (logged).
    Failed,
}

/// The final check of an answer of `client` with data of `vaults`, in the order of a core
/// read: the client, the lock state, the vaults.
fn check_again(core: &Core, client: ClientId, vaults: &BTreeSet<VaultId>) -> Check {
    let set = match core.clients().get(client) {
        Ok(Some(info)) if info.kind == ClientKind::Browser => info.vaults,
        Ok(_) => return Check::Unpaired,
        Err(e) => {
            eprintln!("p2pass-desktop: connected apps: could not check a client again: {e}");
            return Check::Failed;
        }
    };
    if core.lock_state() != LockState::Unlocked {
        Check::Locked
    } else if vaults.is_subset(&set) {
        Check::Fresh
    } else {
        Check::Revoked(set)
    }
}

/// The reply after the final check `check` of `fresh`: the answer when the check passed, else
/// `Unpaired`, `Locked` or `NotFound`. For `Status`: the locked answer, and after a change of the
/// vault set the rows still in the set (still an answer with data).
fn settle(mut fresh: Fresh, check: Check) -> Reply {
    let request_id = fresh.request_id;
    let status = matches!(fresh.answer, Answer::Status { .. });
    Reply::Plain(match check {
        Check::Fresh => return Reply::Data(fresh),
        Check::Revoked(set) if status => {
            if let Answer::Status { vaults, .. } = &mut fresh.answer {
                vaults.retain(|row| set.contains(&row.vault_id));
            }
            fresh.vaults.retain(|v| set.contains(v));
            return Reply::Data(fresh);
        }
        Check::Locked if status => locked_status(request_id),
        Check::Locked => Answer::Locked { request_id },
        Check::Unpaired => Answer::Unpaired { request_id },
        Check::Revoked(_) | Check::Failed => Answer::NotFound { request_id },
    })
}

/// The `Status` answer while locked.
fn locked_status(request_id: u64) -> Answer {
    Answer::Status {
        request_id,
        locked: true,
        vaults: Vec::new(),
    }
}

/// The items of one answer; `secure` is set for the items of one origin.
fn items_of(items: Vec<LoginItem>, secure: Option<bool>) -> Vec<Item> {
    items.into_iter().map(|i| Item::new(i, secure)).collect()
}

/// The vaults of `items`.
fn vaults_of(items: &[Item]) -> BTreeSet<VaultId> {
    items.iter().map(|i| i.vault_id).collect()
}

/// The items of a `SearchResults` answer that fit in one frame, and its `truncated`. Items from
/// the end are dropped while the frame would pass [`MAX_FRAME`]; `more` is true when core found
/// more than it gave.
fn fit(request_id: u64, mut items: Vec<Item>, more: bool) -> (Vec<Item>, bool) {
    // The compact JSON of the answer: the answer with no items, the items, and a comma between
    // two items. A length that cannot be counted is too long.
    let len = |counted: serde_json::Result<usize>| counted.unwrap_or(usize::MAX);
    let sizes: Vec<usize> = items.iter().map(|i| len(proto::encoded_len(i))).collect();
    let all = items.len();
    let frame = |n: usize| {
        let empty = Answer::SearchResults {
            request_id,
            items: Vec::new(),
            truncated: more || n < all,
        };
        sizes[..n]
            .iter()
            .fold(len(proto::encoded_len(&empty)), |sum, size| {
                sum.saturating_add(*size)
            })
            .saturating_add(n.saturating_sub(1))
    };
    let mut n = all;
    while n > 0 && frame(n) > MAX_FRAME {
        n -= 1;
    }
    items.truncate(n);
    (items, more || n < all)
}

impl Handler<'_> {
    /// The answer for a failed core call.
    fn refusal(&self, what: &str, e: ConnectedError) -> Answer {
        let request_id = self.request_id;
        match e {
            ConnectedError::Locked => Answer::Locked { request_id },
            ConnectedError::Unpaired => Answer::Unpaired { request_id },
            ConnectedError::NotFound => Answer::NotFound { request_id },
            ConnectedError::Refused => Answer::Refused { request_id },
            ConnectedError::Changed => Answer::Changed { request_id },
            ConnectedError::Core(e) => {
                eprintln!("p2pass-desktop: connected apps: could not {what}: {e}");
                Answer::NotFound { request_id }
            }
        }
    }

    /// Runs `call` on the blocking pool; a failure is its answer (a panic is `NotFound`).
    async fn run<T: Send + 'static>(
        &self,
        what: &'static str,
        call: impl FnOnce(&Core) -> Result<T, ConnectedError> + Send + 'static,
    ) -> Result<T, Answer> {
        match blocking(&self.shared.core, call).await {
            Some(Ok(value)) => Ok(value),
            Some(Err(e)) => Err(self.refusal(what, e)),
            None => {
                eprintln!("p2pass-desktop: connected apps: could not {what}: it panicked");
                Err(Answer::NotFound {
                    request_id: self.request_id,
                })
            }
        }
    }

    /// Runs `read` on the blocking pool, which gives an answer with vault data and its vaults,
    /// then, in the same blocking call, the final check of those vaults. The count of stale
    /// pushes is read first, for the queue step ([`send`]).
    async fn read_checked(
        &self,
        what: &'static str,
        read: impl FnOnce(&Core) -> Read + Send + 'static,
    ) -> Reply {
        let (request_id, client) = (self.request_id, self.client);
        let seen = self.conn.stale_pushes();
        #[cfg(feature = "test-seams")]
        let hook = self.shared.hooks.take_after_core_call();
        let checked = self
            .run(what, move |core| {
                let read = read(core);
                #[cfg(feature = "test-seams")]
                if let Some(hook) = hook {
                    hook(core);
                }
                let (answer, vaults) = read?;
                let check = check_again(core, client, &vaults);
                Ok((answer, vaults, check))
            })
            .await;
        match checked {
            Ok((answer, vaults, check)) => settle(
                Fresh {
                    answer,
                    request_id,
                    client,
                    vaults,
                    seen,
                },
                check,
            ),
            Err(answer) => Reply::Plain(answer),
        }
    }

    fn refused(&self) -> Reply {
        Reply::Plain(Answer::Refused {
            request_id: self.request_id,
        })
    }

    /// `Status`: the client's vaults that this session reads, or the locked answer.
    async fn status(&self) -> Reply {
        let (request_id, client) = (self.request_id, self.client);
        let read = move |core: &Core| {
            let vaults = core.connected().vaults(client)?;
            let ids = vaults.iter().map(|(v, _)| *v).collect();
            let vaults = vaults
                .into_iter()
                .map(|(vault_id, name)| VaultRow { vault_id, name })
                .collect();
            let answer = Answer::Status {
                request_id,
                locked: false,
                vaults,
            };
            Ok((answer, ids))
        };
        match self.read_checked("read the vaults", read).await {
            Reply::Plain(Answer::Locked { .. }) => Reply::Plain(locked_status(request_id)),
            reply => reply,
        }
    }

    /// `ListMatching`: the Logins of the client's vaults that match `origin`.
    async fn list_matching(&self, origin: String) -> Reply {
        let Some(origin) = Origin::parse(&origin) else {
            return self.refused();
        };
        let (request_id, client) = (self.request_id, self.client);
        let secure = Some(origin.is_secure());
        let read = move |core: &Core| {
            let items = items_of(core.connected().list_matching(client, &origin)?, secure);
            let vaults = vaults_of(&items);
            Ok((Answer::Matches { request_id, items }, vaults))
        };
        self.read_checked("list the matches", read).await
    }

    /// `GetCredential`: the username and the password of `entry` for a fill on `origin`.
    async fn credential(&self, vault: VaultId, entry: EntryId, origin: String) -> Reply {
        let Some(origin) = Origin::parse(&origin) else {
            return self.refused();
        };
        let (request_id, client) = (self.request_id, self.client);
        let read = move |core: &Core| {
            let credential = core.connected().credential(client, vault, entry, &origin)?;
            let answer = Answer::Credential {
                request_id,
                password: HexSecret::encode(&credential.password),
                username: credential.username,
            };
            Ok((answer, BTreeSet::from([vault])))
        };
        self.read_checked("read a credential", read).await
    }

    /// `PopupSearch`: at most [`SEARCH_LIMIT`] Logins whose title, username or URLs contain
    /// `query`, fewer when the frame would pass [`MAX_FRAME`].
    async fn search(&self, query: String) -> Reply {
        let (request_id, client) = (self.request_id, self.client);
        let read = move |core: &Core| {
            let (items, more) = core.connected().search(client, &query, SEARCH_LIMIT)?;
            let (items, truncated) = fit(request_id, items_of(items, None), more);
            let vaults = vaults_of(&items);
            let answer = Answer::SearchResults {
                request_id,
                items,
                truncated,
            };
            Ok((answer, vaults))
        };
        self.read_checked("search", read).await
    }

    /// `CheckLogin`: a captured login against the stored Logins of `origin` (§7.4 step 3).
    async fn check_login(
        &self,
        origin: String,
        username: String,
        password: HexSecret,
        current_password: Option<HexSecret>,
    ) -> Reply {
        let request_id = self.request_id;
        let Some(origin) = Origin::parse(&origin) else {
            return self.refused();
        };
        // The server refused a request whose passwords do not decode.
        let Some(password) = password.decode() else {
            return Reply::Plain(Answer::NotFound { request_id });
        };
        let current = match current_password.as_ref().map(HexSecret::decode) {
            Some(None) => return Reply::Plain(Answer::NotFound { request_id }),
            current => current.flatten(),
        };
        let (client, secure) = (self.client, Some(origin.is_secure()));
        let read = move |core: &Core| {
            let current = current.as_deref().map(String::as_str);
            let check = core
                .connected()
                .check_login(client, &origin, &username, &password, current)?;
            let items = items_of(check.items, secure);
            let vaults = vaults_of(&items);
            let answer = Answer::LoginCheck {
                request_id,
                status: LoginStatus::from(check.status),
                items,
            };
            Ok((answer, vaults))
        };
        self.read_checked("check a login", read).await
    }

    /// `SaveCredential`: a new Login in `vault` for a captured login on `origin`.
    async fn save(
        &self,
        origin: String,
        vault: VaultId,
        username: String,
        password: HexSecret,
    ) -> Answer {
        let request_id = self.request_id;
        let Some(origin) = Origin::parse(&origin) else {
            return Answer::Refused { request_id };
        };
        // The server refused a request whose password does not decode.
        let Some(password) = password.decode() else {
            return Answer::NotFound { request_id };
        };
        let client = self.client;
        let write = move |core: &Core| {
            core.connected()
                .save_login(client, &origin, vault, &username, &password)
        };
        match self.run("save a login", write).await {
            Ok(entry_id) => Answer::Saved {
                request_id,
                entry_id,
            },
            Err(answer) => answer,
        }
    }

    /// `UpdatePassword`: the password patch of `entry` (§4.3).
    async fn update_password(
        &self,
        (vault, entry): (VaultId, EntryId),
        origin: String,
        username: String,
        password: HexSecret,
    ) -> Answer {
        let request_id = self.request_id;
        let Some(origin) = Origin::parse(&origin) else {
            return Answer::Refused { request_id };
        };
        // The server refused a request whose password does not decode.
        let Some(password) = password.decode() else {
            return Answer::NotFound { request_id };
        };
        let client = self.client;
        let write = move |core: &Core| {
            core.connected()
                .update_password(client, vault, entry, &origin, &username, &password)
        };
        match self.run("update a password", write).await {
            Ok(()) => Answer::Updated { request_id },
            Err(answer) => answer,
        }
    }

    /// `OpenEntry`: shows `entry` in the app if it is a Login in the client's vaults.
    async fn open_entry(&self, vault: VaultId, entry: EntryId) -> Answer {
        let request_id = self.request_id;
        let client = self.client;
        let check = move |core: &Core| core.connected().open_check(client, vault, entry);
        match self.run("check an entry to open", check).await {
            Ok(()) => {
                self.shared.ui.open_entry(vault, entry);
                Answer::Done { request_id }
            }
            Err(answer) => answer,
        }
    }
}
