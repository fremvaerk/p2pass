//! The answers to the requests with a token (design 2026-11-19 §4.2, §5, §6.2, §7.3, §7.4):
//! `ShowApp`, `Status` and the entry messages. [`answer`] runs the server's token check first;
//! then a [`Handler`] has the client.
//!
//! A handler parses the origin of its request (`Origin::parse`; one that does not parse is
//! `Refused`), runs its core call on the blocking pool and turns a `ConnectedError` into its
//! answer (a core error is `NotFound`, and logged).
//!
//! **Answers check again** (§4.2). An answer with vault data (`Status`, `Matches`, `Credential`,
//! `SearchResults`, `LoginCheck`) is checked again in the same blocking call, after the read:
//! the client still exists, it still has each vault of the answer, and the core is unlocked.
//! Else the answer is `Unpaired`, `NotFound` or `Locked`, and the data is dropped. For `Status`
//! it is `Unpaired` or the locked answer, and after a change of the vault set the answer keeps
//! only the vaults still in the set (the `AclChanged` push makes the browser ask again). The
//! writes (`Saved`, `Updated`) and `Done` are not checked again: core checks a write in its own
//! transaction, and a written record stays written after a lock.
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

/// The answer to `req`, but not to a `Pair` (it answers on its own): `None` for a `Cancel`, and
/// when the token check answered already.
pub(super) async fn answer(
    shared: &Arc<Shared>,
    conn: &Arc<Conn>,
    req: Request,
    ticket: Ticket,
) -> Option<Answer> {
    let request_id = ticket.request_id;
    // The token check, then the handler of the client.
    let handler = |token| async move {
        let client = authorize(shared, conn, ticket, token).await?;
        Some(Handler {
            shared,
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
            Answer::Done { request_id }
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
            handler.save(origin, vault_id, username, password).await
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
            handler
                .update_password(entry, origin, username, password)
                .await
        }
        Request::OpenEntry {
            token,
            vault_id,
            entry_id,
            ..
        } => handler(token).await?.open_entry(vault_id, entry_id).await,
    })
}

/// The handler of one request with a good token.
struct Handler<'a> {
    shared: &'a Shared,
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

    /// Runs `read` on the blocking pool, then, in the same blocking call, the final check of
    /// the vaults that `vaults` names in its result.
    async fn read_checked<T: Send + 'static>(
        &self,
        what: &'static str,
        read: impl FnOnce(&Core) -> Result<T, ConnectedError> + Send + 'static,
        vaults: impl FnOnce(&T) -> BTreeSet<VaultId> + Send + 'static,
    ) -> Result<(T, Check), Answer> {
        let client = self.client;
        #[cfg(feature = "test-seams")]
        let hook = self.shared.take_after_core_call();
        self.run(what, move |core| {
            let value = read(core);
            #[cfg(feature = "test-seams")]
            if let Some(hook) = hook {
                hook(core);
            }
            let value = value?;
            let check = check_again(core, client, &vaults(&value));
            Ok((value, check))
        })
        .await
    }

    /// [`Handler::read_checked`] for an answer that is `Unpaired`, `Locked` or `NotFound` when
    /// the final check fails.
    async fn checked<T: Send + 'static>(
        &self,
        what: &'static str,
        read: impl FnOnce(&Core) -> Result<T, ConnectedError> + Send + 'static,
        vaults: impl FnOnce(&T) -> BTreeSet<VaultId> + Send + 'static,
    ) -> Result<T, Answer> {
        let request_id = self.request_id;
        let (value, check) = self.read_checked(what, read, vaults).await?;
        match check {
            Check::Fresh => Ok(value),
            Check::Unpaired => Err(Answer::Unpaired { request_id }),
            Check::Locked => Err(Answer::Locked { request_id }),
            Check::Revoked(_) | Check::Failed => Err(Answer::NotFound { request_id }),
        }
    }

    /// `Status`: the client's vaults that this session reads, or the locked answer.
    async fn status(&self) -> Answer {
        let request_id = self.request_id;
        let client = self.client;
        let locked = Answer::Status {
            request_id,
            locked: true,
            vaults: Vec::new(),
        };
        let read = self.read_checked(
            "read the vaults",
            move |core| core.connected().vaults(client),
            |vaults: &Vec<(VaultId, String)>| vaults.iter().map(|(v, _)| *v).collect(),
        );
        let vaults = match read.await {
            Ok((vaults, Check::Fresh)) => vaults,
            Ok((mut vaults, Check::Revoked(set))) => {
                vaults.retain(|(v, _)| set.contains(v));
                vaults
            }
            Ok((_, Check::Locked)) | Err(Answer::Locked { .. }) => return locked,
            Ok((_, Check::Unpaired)) => return Answer::Unpaired { request_id },
            Ok((_, Check::Failed)) => return Answer::NotFound { request_id },
            Err(answer) => return answer,
        };
        Answer::Status {
            request_id,
            locked: false,
            vaults: vaults
                .into_iter()
                .map(|(vault_id, name)| VaultRow { vault_id, name })
                .collect(),
        }
    }

    /// `ListMatching`: the Logins of the client's vaults that match `origin`.
    async fn list_matching(&self, origin: String) -> Answer {
        let request_id = self.request_id;
        let Some(origin) = Origin::parse(&origin) else {
            return Answer::Refused { request_id };
        };
        let (client, secure) = (self.client, Some(origin.is_secure()));
        let read = move |core: &Core| {
            let items = core.connected().list_matching(client, &origin)?;
            Ok(items_of(items, secure))
        };
        match self
            .checked("list the matches", read, |items| vaults_of(items))
            .await
        {
            Ok(items) => Answer::Matches { request_id, items },
            Err(answer) => answer,
        }
    }

    /// `GetCredential`: the username and the password of `entry` for a fill on `origin`.
    async fn credential(&self, vault: VaultId, entry: EntryId, origin: String) -> Answer {
        let request_id = self.request_id;
        let Some(origin) = Origin::parse(&origin) else {
            return Answer::Refused { request_id };
        };
        let client = self.client;
        let read = move |core: &Core| core.connected().credential(client, vault, entry, &origin);
        let vaults = move |_: &_| BTreeSet::from([vault]);
        match self.checked("read a credential", read, vaults).await {
            Ok(credential) => Answer::Credential {
                request_id,
                password: HexSecret::encode(&credential.password),
                username: credential.username,
            },
            Err(answer) => answer,
        }
    }

    /// `PopupSearch`: at most [`SEARCH_LIMIT`] Logins whose title, username or URLs contain
    /// `query`, fewer when the frame would pass [`MAX_FRAME`].
    async fn search(&self, query: String) -> Answer {
        let (request_id, client) = (self.request_id, self.client);
        let read = move |core: &Core| {
            let (items, more) = core.connected().search(client, &query, SEARCH_LIMIT)?;
            Ok(fit(request_id, items_of(items, None), more))
        };
        let vaults = |(items, _): &(Vec<Item>, bool)| vaults_of(items);
        match self.checked("search", read, vaults).await {
            Ok((items, truncated)) => Answer::SearchResults {
                request_id,
                items,
                truncated,
            },
            Err(answer) => answer,
        }
    }

    /// `CheckLogin`: a captured login against the stored Logins of `origin` (§7.4 step 3).
    async fn check_login(
        &self,
        origin: String,
        username: String,
        password: HexSecret,
        current_password: Option<HexSecret>,
    ) -> Answer {
        let request_id = self.request_id;
        let Some(origin) = Origin::parse(&origin) else {
            return Answer::Refused { request_id };
        };
        // The server refused a request whose passwords do not decode.
        let Some(password) = password.decode() else {
            return Answer::NotFound { request_id };
        };
        let current = match current_password.as_ref().map(HexSecret::decode) {
            Some(None) => return Answer::NotFound { request_id },
            current => current.flatten(),
        };
        let (client, secure) = (self.client, Some(origin.is_secure()));
        let read = move |core: &Core| {
            let current = current.as_deref().map(String::as_str);
            let check = core
                .connected()
                .check_login(client, &origin, &username, &password, current)?;
            Ok((
                LoginStatus::from(check.status),
                items_of(check.items, secure),
            ))
        };
        let vaults = |(_, items): &(LoginStatus, Vec<Item>)| vaults_of(items);
        match self.checked("check a login", read, vaults).await {
            Ok((status, items)) => Answer::LoginCheck {
                request_id,
                status,
                items,
            },
            Err(answer) => answer,
        }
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
