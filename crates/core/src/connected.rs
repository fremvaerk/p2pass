//! What a connected app may do (design 2026-11-19 §4.3, §5, §7.4): list and fill the Logins of
//! a page, search Logins, check a captured login, save a new Login and patch a password.
//!
//! Every call takes the client id. Only a client of kind `Browser` may call; any other kind is
//! `Unpaired`. A call uses only the vaults in the client's set that this session reads, and
//! only live Logins take part. A write checks the client inside its own store transaction, so
//! a write that waits behind a removal or a revocation writes nothing.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use rusqlite::Transaction;
use zeroize::{Zeroize, Zeroizing};

use crate::core::{Core, CoreEvent, Unlocked};
use crate::entry::{open_current, stamped};
use crate::index::IndexRow;
use crate::model::{Entry, EntryBody, Kind, Login};
use crate::origin::{Origin, entry_matches, url_matches};
use crate::store::Store;
use crate::{ClientId, ClientKind, EntryId, Error, Result, VaultId};

/// One Login as a connected app sees it: names only, never a password or a URL.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginItem {
    pub vault: VaultId,
    pub vault_name: String,
    pub entry: EntryId,
    pub title: String,
    pub username: String,
}

/// Shows the ids only: no title and no username.
impl fmt::Debug for LoginItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginItem")
            .field("vault", &self.vault)
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

/// The username and the password of a Login. Both are wiped on drop and never shown in
/// `Debug`.
pub struct Credential {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(..)")
    }
}

/// What a captured login is, compared with the stored Logins of its origin (§7.4 step 3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CheckStatus {
    /// A stored Login has the captured password: nothing to do.
    Known,
    /// No stored Login is this account: offer to save it.
    New,
    /// The account is stored with another password: offer to update it.
    Changed,
}

/// The answer of `ConnectedApi::check_login`. `items` are the accounts for `Changed`, else
/// empty.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LoginCheck {
    pub status: CheckStatus,
    pub items: Vec<LoginItem>,
}

/// Every failure of a connected-app call. The texts hold no secret.
#[derive(thiserror::Error, Debug)]
pub enum ConnectedError {
    #[error("the vault store is locked")]
    Locked,
    /// No `Browser` client has this id (never paired, removed, or a client of another kind).
    #[error("the connected app is not paired")]
    Unpaired,
    /// No such live Login in the client's vaults. A vault outside the set gives this too.
    #[error("not found")]
    NotFound,
    /// The Login does not match the origin.
    #[error("the entry does not match the site")]
    Refused,
    /// The stored username is not the one the call gave.
    #[error("the stored username changed")]
    Changed,
    #[error(transparent)]
    Core(Error),
}

impl From<Error> for ConnectedError {
    fn from(e: Error) -> ConnectedError {
        match e {
            Error::Locked => ConnectedError::Locked,
            Error::NotFound => ConnectedError::NotFound,
            e => ConnectedError::Core(e),
        }
    }
}

/// The result of a connected-app call.
pub type ConnectedResult<T> = std::result::Result<T, ConnectedError>;

/// The connected-app calls; `Core::connected()`.
///
/// The order of the checks: a read checks the client first (`Unpaired`, also while locked,
/// as the server's token check does), then the lock state (`Locked`). A write checks the lock
/// state first and the client inside its transaction.
pub struct ConnectedApi<'a> {
    core: &'a Core,
}

impl Core {
    pub fn connected(&self) -> ConnectedApi<'_> {
        ConnectedApi { core: self }
    }
}

/// The Login of `e` if `e` is a live Login.
fn live_login(e: &Entry) -> Option<&Login> {
    match &e.body {
        EntryBody::Login(l) if !e.deleted => Some(l),
        _ => None,
    }
}

/// True for the index rows of live Logins.
fn is_live_login(r: &IndexRow) -> bool {
    r.kind == Kind::Login && !r.deleted
}

/// The names of `vaults`, from the vault metadata rows of the index. A vault without one has
/// an empty name, as in `VaultApi::list`.
fn vault_names(rows: &[IndexRow], vaults: &BTreeSet<VaultId>) -> HashMap<VaultId, String> {
    let mut names: HashMap<VaultId, String> = vaults.iter().map(|v| (*v, String::new())).collect();
    for r in rows {
        if r.entry_id == EntryId::VAULT_META
            && r.kind == Kind::VaultMeta
            && let Some(name) = names.get_mut(&r.vault)
        {
            *name = r.title.to_string();
        }
    }
    names
}

/// The item of the index row `r`.
fn item_of(r: &IndexRow, names: &HashMap<VaultId, String>) -> LoginItem {
    LoginItem {
        vault: r.vault,
        vault_name: names.get(&r.vault).cloned().unwrap_or_default(),
        entry: r.entry_id,
        title: r.title.to_string(),
        username: r
            .username
            .as_ref()
            .map(|s| s.to_string())
            .unwrap_or_default(),
    }
}

/// Sorts by title (case-insensitive), then vault name, then entry id.
fn sort_items(items: &mut [LoginItem]) {
    items.sort_by_cached_key(|i| (i.title.to_lowercase(), i.vault_name.clone(), i.entry));
}

/// A refusal of a write: nothing written, no index row.
fn refuse<T>(e: ConnectedError) -> Result<(ConnectedResult<T>, Vec<IndexRow>)> {
    Ok((Err(e), Vec::new()))
}

/// The check of a write inside its transaction: the client exists and has kind `Browser`
/// (`Unpaired`), and it has `vault` in its set (`NotFound`). Client changes take the same
/// store mutex, so the answer holds until the commit.
fn client_may_write(
    tx: &Transaction,
    client: ClientId,
    vault: VaultId,
) -> Result<ConnectedResult<()>> {
    Ok(match Store::client_access_tx(tx, client)? {
        Some((ClientKind::Browser, set)) if set.contains(&vault) => Ok(()),
        Some((ClientKind::Browser, _)) => Err(ConnectedError::NotFound),
        _ => Err(ConnectedError::Unpaired),
    })
}

impl ConnectedApi<'_> {
    /// The vault set of `client`. Works while locked; `Unpaired` for an unknown client and for
    /// a client that is not of kind `Browser`.
    fn client_set(&self, client: ClientId) -> ConnectedResult<BTreeSet<VaultId>> {
        match self.core.store().client_by_id(client)? {
            Some(info) if info.kind == ClientKind::Browser => Ok(info.vaults),
            _ => Err(ConnectedError::Unpaired),
        }
    }

    /// Runs `f` on the unlocked state with the vaults of `client` that this session reads.
    /// `Unpaired` first, then `Locked`, also for a lock while `f` runs.
    fn read<T>(
        &self,
        client: ClientId,
        f: impl FnOnce(&Unlocked, BTreeSet<VaultId>) -> ConnectedResult<T>,
    ) -> ConnectedResult<T> {
        let set = self.client_set(client)?;
        self.core.with_unlocked(|u| {
            let readable: BTreeSet<VaultId> = {
                let keys = u.vault_keys();
                set.into_iter().filter(|v| keys.contains_key(v)).collect()
            };
            Ok(f(u, readable))
        })?
    }

    /// The live Logins of the readable vaults whose index row passes `keep`, sorted.
    fn items(
        u: &Unlocked,
        readable: &BTreeSet<VaultId>,
        keep: impl Fn(&IndexRow) -> bool,
    ) -> Vec<LoginItem> {
        let index = u.index();
        let names = vault_names(index.rows(), readable);
        let mut items: Vec<LoginItem> = index
            .rows()
            .iter()
            .filter(|r| is_live_login(r) && readable.contains(&r.vault) && keep(r))
            .map(|r| item_of(r, &names))
            .collect();
        drop(index);
        sort_items(&mut items);
        items
    }

    /// The current record of `entry` if it is a live Login in a readable vault, else
    /// `NotFound`. Takes the store, then the vault keys (the lock order).
    fn current_login(
        &self,
        u: &Unlocked,
        readable: &BTreeSet<VaultId>,
        vault: VaultId,
        entry: EntryId,
    ) -> ConnectedResult<Entry> {
        if !readable.contains(&vault) {
            return Err(ConnectedError::NotFound);
        }
        let history = self.core.store().records_for_entry(vault, entry)?;
        let keys = u.vault_keys();
        let vk = keys.get(&vault).ok_or(ConnectedError::NotFound)?;
        open_current(&history, vk)
            .map(|(_, e)| e)
            .filter(|e| live_login(e).is_some())
            .ok_or(ConnectedError::NotFound)
    }

    /// The vaults of `client` that this session reads, with their names, sorted by name, then
    /// id.
    pub fn vaults(&self, client: ClientId) -> ConnectedResult<Vec<(VaultId, String)>> {
        self.read(client, |u, readable| {
            let mut names = {
                let index = u.index();
                vault_names(index.rows(), &readable)
            };
            let mut out: Vec<(VaultId, String)> = readable
                .iter()
                .map(|v| (*v, names.remove(v).unwrap_or_default()))
                .collect();
            out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
            Ok(out)
        })
    }

    /// The live Logins of the client's vaults with a URL that matches `origin` (§6.2), from
    /// the in-memory index.
    pub fn list_matching(
        &self,
        client: ClientId,
        origin: &Origin,
    ) -> ConnectedResult<Vec<LoginItem>> {
        self.read(client, |u, readable| {
            Ok(Self::items(u, &readable, |r| {
                r.urls.iter().any(|url| url_matches(url, origin))
            }))
        })
    }

    /// The username and the password of `entry` for a fill. It does not use the index: the
    /// match runs on the URLs of the decrypted current record, the record whose secret it
    /// returns. `NotFound` outside the client's vaults or for an entry that is not a live
    /// Login, `Refused` when it does not match `origin`.
    pub fn credential(
        &self,
        client: ClientId,
        vault: VaultId,
        entry: EntryId,
        origin: &Origin,
    ) -> ConnectedResult<Credential> {
        self.read(client, |u, readable| {
            let current = self.current_login(u, &readable, vault, entry)?;
            let login = live_login(&current).ok_or(ConnectedError::NotFound)?;
            if !entry_matches(&login.urls, origin) {
                return Err(ConnectedError::Refused);
            }
            Ok(Credential {
                username: Zeroizing::new(login.username.clone()),
                password: Zeroizing::new(login.password.clone()),
            })
        })
    }

    /// For `OpenEntry`: `Ok` if `entry` is a live Login in the client's vaults, else
    /// `NotFound`. No origin.
    pub fn open_check(
        &self,
        client: ClientId,
        vault: VaultId,
        entry: EntryId,
    ) -> ConnectedResult<()> {
        self.read(client, |u, readable| {
            self.current_login(u, &readable, vault, entry).map(drop)
        })
    }

    /// The live Logins of the client's vaults whose title, username or URLs contain `query`,
    /// ignoring case (the `Core::search` rule). At most `limit` items, and `true` when more
    /// exist. An empty query has no hits.
    pub fn search(
        &self,
        client: ClientId,
        query: &str,
        limit: usize,
    ) -> ConnectedResult<(Vec<LoginItem>, bool)> {
        self.read(client, |u, readable| {
            if query.is_empty() {
                return Ok((Vec::new(), false));
            }
            let needle = query.to_lowercase();
            let has = |s: &str| s.to_lowercase().contains(&needle);
            let mut items = Self::items(u, &readable, |r| {
                has(&r.title) || r.username.iter().any(|s| has(s)) || r.urls.iter().any(|s| has(s))
            });
            let more = items.len() > limit;
            items.truncate(limit);
            Ok((items, more))
        })
    }

    /// Compares a captured login with the Logins that match `origin` (§7.4 step 3). The
    /// captured username is trimmed; stored usernames are compared as they are, exactly.
    ///
    /// The index selects the candidates; then each current record is decrypted, and only a
    /// live Login whose decrypted URLs still match `origin` stays a candidate (an edit or a
    /// sync can come between the two steps). The items show the decrypted title and username.
    ///
    /// - A username: the set is the candidates with it. `Known` if one has `password`, else
    ///   `Changed` with the set, else `New`.
    /// - No username and a `current_password`: the set is the candidates whose password is
    ///   `current_password`. `Changed` with the set, else `Known` if any candidate has
    ///   `password`, else `New`.
    /// - No username and no `current_password`: `Known` if any candidate has `password`, else
    ///   `New`.
    pub fn check_login(
        &self,
        client: ClientId,
        origin: &Origin,
        username: &str,
        password: &str,
        current_password: Option<&str>,
    ) -> ConnectedResult<LoginCheck> {
        self.read(client, |u, readable| {
            let listed = Self::items(u, &readable, |r| {
                r.urls.iter().any(|url| url_matches(url, origin))
            });
            self.core.test_hook("check_login_after_select");
            // The current records, decrypted as `EntryApi::get` does: the store, then the keys.
            let store = self.core.store();
            let keys = u.vault_keys();
            let mut candidates: Vec<(LoginItem, Entry)> = Vec::with_capacity(listed.len());
            for mut item in listed {
                let Some(vk) = keys.get(&item.vault) else {
                    continue;
                };
                let history = store.records_for_entry(item.vault, item.entry)?;
                let Some((_, e)) = open_current(&history, vk) else {
                    continue;
                };
                let Some(login) = live_login(&e).filter(|l| entry_matches(&l.urls, origin)) else {
                    continue;
                };
                item.title = login.title.clone();
                item.username = login.username.clone();
                candidates.push((item, e));
            }
            drop(keys);
            drop(store);
            let has_password = |pw: &str| {
                candidates
                    .iter()
                    .any(|(_, e)| live_login(e).is_some_and(|l| l.password == pw))
            };
            let user = username.trim();
            let (status, set) = if !user.is_empty() {
                let set: Vec<&(LoginItem, Entry)> = candidates
                    .iter()
                    .filter(|(_, e)| live_login(e).is_some_and(|l| l.username == user))
                    .collect();
                if set
                    .iter()
                    .any(|(_, e)| live_login(e).is_some_and(|l| l.password == password))
                {
                    (CheckStatus::Known, Vec::new())
                } else if !set.is_empty() {
                    (CheckStatus::Changed, set)
                } else {
                    (CheckStatus::New, Vec::new())
                }
            } else if let Some(current) = current_password {
                let set: Vec<&(LoginItem, Entry)> = candidates
                    .iter()
                    .filter(|(_, e)| live_login(e).is_some_and(|l| l.password == current))
                    .collect();
                if !set.is_empty() {
                    (CheckStatus::Changed, set)
                } else if has_password(password) {
                    (CheckStatus::Known, Vec::new())
                } else {
                    (CheckStatus::New, Vec::new())
                }
            } else if has_password(password) {
                (CheckStatus::Known, Vec::new())
            } else {
                (CheckStatus::New, Vec::new())
            };
            let mut items: Vec<LoginItem> = set.into_iter().map(|(item, _)| item.clone()).collect();
            sort_items(&mut items);
            Ok(LoginCheck { status, items })
        })
    }

    /// Runs one checked write (`save_login`, `update_password`). `f` runs inside the write
    /// transaction (`Core::commit_writes`): it returns a refusal with no index row before it
    /// writes anything, or the result and the row of the one record it wrote.
    ///
    /// After the commit it sends `EntriesChanged` for `vault`. A lock that comes after the
    /// commit does not turn the result into `Locked`: the record is stored, so the call
    /// returns the committed result. `Locked` means nothing was written.
    fn write<T: Copy>(
        &self,
        vault: VaultId,
        f: impl FnOnce(&Transaction, &Unlocked) -> Result<(ConnectedResult<T>, Vec<IndexRow>)>,
    ) -> ConnectedResult<T> {
        let core = self.core;
        let mut committed = None;
        let out = core.with_unlocked(|u| {
            let outcome = core.commit_writes(u, |tx| f(tx, u))?;
            if let Ok(value) = outcome {
                committed = Some(value);
                core.test_hook("connected_after_commit");
                core.broadcast(CoreEvent::EntriesChanged { vault });
            }
            Ok(outcome)
        });
        match committed {
            Some(value) => Ok(value),
            None => out?,
        }
    }

    /// Writes a new Login for a captured login (§7.4 step 4): title = the origin's host, the
    /// username and the password, `urls = [origin]`, no TOTP, no notes and no folder.
    /// `Unpaired` or `NotFound` (a vault outside the set) from the check inside the write
    /// transaction; nothing is written then. Sends `EntriesChanged`.
    pub fn save_login(
        &self,
        client: ClientId,
        origin: &Origin,
        vault: VaultId,
        username: &str,
        password: &str,
    ) -> ConnectedResult<EntryId> {
        let core = self.core;
        let entry = Entry::new(EntryBody::Login(Login {
            title: origin.host().to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            urls: vec![origin.to_entry_url()],
            totp_secret: None,
            notes: String::new(),
        }));
        self.write(vault, |tx, u| {
            if let Err(e) = client_may_write(tx, client, vault)? {
                return refuse(e);
            }
            let keys = u.vault_keys();
            let Some(vk) = keys.get(&vault) else {
                return refuse(ConnectedError::NotFound);
            };
            // A new random id has no record.
            let to_write = stamped(core, &entry, false);
            let (_, row) = core.write_entry_record_with(tx, u, vault, vk, &to_write)?;
            Ok((Ok(entry.entry_id), vec![row]))
        })
    }

    /// The password patch (§4.3): in one write transaction, loads the current version of
    /// `entry` and writes it again with only the password replaced. The checks, in order:
    /// the client (`Unpaired`, or `NotFound` for a vault outside its set), a live Login
    /// (`NotFound`), a match with `origin` (`Refused`), and a stored username equal to
    /// `username` (`Changed`). A refusal writes nothing. Sends `EntriesChanged`.
    pub fn update_password(
        &self,
        client: ClientId,
        vault: VaultId,
        entry: EntryId,
        origin: &Origin,
        username: &str,
        password: &str,
    ) -> ConnectedResult<()> {
        let core = self.core;
        self.write(vault, |tx, u| {
            if let Err(e) = client_may_write(tx, client, vault)? {
                return refuse(e);
            }
            let keys = u.vault_keys();
            let Some(vk) = keys.get(&vault) else {
                return refuse(ConnectedError::NotFound);
            };
            let history = Store::records_for_entry_tx(tx, vault, entry)?;
            let Some(mut next) = open_current(&history, vk).map(|(_, e)| e) else {
                return refuse(ConnectedError::NotFound);
            };
            let Some(login) = live_login(&next) else {
                return refuse(ConnectedError::NotFound);
            };
            if !entry_matches(&login.urls, origin) {
                return refuse(ConnectedError::Refused);
            }
            if login.username != username {
                return refuse(ConnectedError::Changed);
            }
            if let EntryBody::Login(l) = &mut next.body {
                let mut old = std::mem::replace(&mut l.password, password.to_owned());
                old.zeroize();
            }
            let to_write = stamped(core, &next, true);
            let (_, row) = core.write_entry_record_with(tx, u, vault, vk, &to_write)?;
            Ok((Ok(()), vec![row]))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::CoreEvent;
    use crate::model::{Card, Entry, EntryBody, Login, Secret, SecretField, SecretValue};
    use crate::testutil::core_in;
    use crate::{ClientKind, LockState};

    const PW: &str = "correct horse";

    struct Fixture {
        _dir: tempfile::TempDir,
        c: Core,
        a: VaultId,
        b: VaultId,
        client: ClientId,
    }

    /// A core with vaults A and B and a Browser client that has only A.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        let a = c.vault().create("A").unwrap();
        let b = c.vault().create("B").unwrap();
        let (client, _) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[a])
            .unwrap();
        Fixture {
            _dir: dir,
            c,
            a,
            b,
            client,
        }
    }

    fn origin(s: &str) -> Origin {
        Origin::parse(s).unwrap()
    }

    fn login_entry(title: &str, username: &str, password: &str, urls: &[&str]) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: username.into(),
            password: password.into(),
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            totp_secret: None,
            notes: String::new(),
        }))
    }

    fn save(f: &Fixture, vault: VaultId, e: &Entry) -> EntryId {
        f.c.entry().save(vault, e).unwrap()
    }

    fn add_login(f: &Fixture, vault: VaultId, title: &str, user: &str, pw: &str) -> EntryId {
        save(
            f,
            vault,
            &login_entry(title, user, pw, &["https://a.example/login"]),
        )
    }

    fn secret_entry(title: &str) -> Entry {
        Entry::new(EntryBody::Secret(Secret {
            title: title.into(),
            fields: vec![SecretField {
                name: "url".into(),
                value: SecretValue::Text("https://a.example".into()),
                concealed: false,
            }],
            notes: String::new(),
            confirm_on_use: false,
        }))
    }

    fn the_login(f: &Fixture, vault: VaultId, id: EntryId) -> Login {
        match f.c.entry().get(vault, id).unwrap().body {
            EntryBody::Login(l) => l,
            other => panic!("not a login: {other:?}"),
        }
    }

    fn records(f: &Fixture, vault: VaultId) -> u64 {
        f.c.store().record_count(vault).unwrap()
    }

    fn clock(f: &Fixture) -> crate::Hlc {
        f.c.store().load_clock().unwrap()
    }

    fn entries_changed(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> usize {
        let mut n = 0;
        while let Ok(e) = rx.try_recv() {
            if matches!(e, CoreEvent::EntriesChanged { .. }) {
                n += 1;
            }
        }
        n
    }

    fn titles(items: &[LoginItem]) -> Vec<&str> {
        items.iter().map(|i| i.title.as_str()).collect()
    }

    #[test]
    fn list_matching_uses_client_vaults_and_origin() {
        let f = fixture();
        let in_a = add_login(&f, f.a, "Site", "alice", "pw-a");
        add_login(&f, f.b, "Site in B", "alice", "pw-b");
        save(&f, f.a, &secret_entry("https://a.example"));
        let gone = add_login(&f, f.a, "Deleted", "old", "pw-old");
        f.c.entry().delete(f.a, gone).unwrap();
        save(
            &f,
            f.a,
            &login_entry("Other", "x", "y", &["https://other.example"]),
        );
        save(
            &f,
            f.a,
            &login_entry("alpha", "x", "y", &["https://a.example/signin"]),
        );

        let items =
            f.c.connected()
                .list_matching(f.client, &origin("https://a.example"))
                .unwrap();
        assert_eq!(titles(&items), ["alpha", "Site"]);
        let site = &items[1];
        assert_eq!(
            site,
            &LoginItem {
                vault: f.a,
                vault_name: "A".into(),
                entry: in_a,
                title: "Site".into(),
                username: "alice".into(),
            }
        );
        // The http origin of the same host is another origin.
        assert!(
            f.c.connected()
                .list_matching(f.client, &origin("http://a.example"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn vaults_lists_only_the_client_set() {
        let f = fixture();
        assert_eq!(
            f.c.connected().vaults(f.client).unwrap(),
            vec![(f.a, "A".to_owned())]
        );
        f.c.clients().set_vaults(f.client, &[f.b, f.a]).unwrap();
        assert_eq!(
            f.c.connected().vaults(f.client).unwrap(),
            vec![(f.a, "A".to_owned()), (f.b, "B".to_owned())]
        );
    }

    #[test]
    fn credential_refused_for_other_origin() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "s3cret");
        let in_b = add_login(&f, f.b, "Site", "alice", "other");
        let secret = save(&f, f.a, &secret_entry("https://a.example"));
        let api = f.c.connected();

        let cred = api
            .credential(f.client, f.a, id, &origin("https://a.example"))
            .unwrap();
        assert_eq!(cred.username.as_str(), "alice");
        assert_eq!(cred.password.as_str(), "s3cret");
        assert_eq!(format!("{cred:?}"), "Credential(..)");
        assert!(matches!(
            api.credential(f.client, f.a, id, &origin("https://b.example")),
            Err(ConnectedError::Refused)
        ));
        assert!(matches!(
            api.credential(f.client, f.b, in_b, &origin("https://a.example")),
            Err(ConnectedError::NotFound)
        ));
        assert!(matches!(
            api.credential(f.client, f.a, secret, &origin("https://a.example")),
            Err(ConnectedError::NotFound)
        ));
        assert!(matches!(
            api.credential(
                f.client,
                f.a,
                EntryId([5; 16]),
                &origin("https://a.example")
            ),
            Err(ConnectedError::NotFound)
        ));
    }

    #[test]
    fn open_check_needs_client_vault() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "pw");
        let in_b = add_login(&f, f.b, "Site", "alice", "pw");
        let gone = add_login(&f, f.a, "Gone", "bob", "pw");
        f.c.entry().delete(f.a, gone).unwrap();
        let secret = save(&f, f.a, &secret_entry("s"));
        let api = f.c.connected();

        api.open_check(f.client, f.a, id).unwrap();
        assert!(matches!(
            api.open_check(f.client, f.b, in_b),
            Err(ConnectedError::NotFound)
        ));
        assert!(matches!(
            api.open_check(f.client, f.a, gone),
            Err(ConnectedError::NotFound)
        ));
        assert!(matches!(
            api.open_check(f.client, f.a, secret),
            Err(ConnectedError::NotFound)
        ));
    }

    #[test]
    fn refused_write_commits_nothing() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "old");
        let count = records(&f, f.a);
        let before = clock(&f);
        assert!(matches!(
            f.c.connected().update_password(
                f.client,
                f.a,
                id,
                &origin("https://b.example"),
                "alice",
                "new"
            ),
            Err(ConnectedError::Refused)
        ));
        assert_eq!(records(&f, f.a), count);
        assert_eq!(clock(&f), before);
        // A write that passes the checks moves the clock, so the check above has teeth.
        f.c.connected()
            .update_password(
                f.client,
                f.a,
                id,
                &origin("https://a.example"),
                "alice",
                "new",
            )
            .unwrap();
        assert_eq!(records(&f, f.a), count + 1);
        assert_ne!(clock(&f), before);
    }

    /// Every call, each mapped to `()` so one list can hold them.
    fn every_call(f: &Fixture, client: ClientId, id: EntryId) -> Vec<ConnectedResult<()>> {
        let api = f.c.connected();
        let o = origin("https://a.example");
        vec![
            api.vaults(client).map(drop),
            api.list_matching(client, &o).map(drop),
            api.credential(client, f.a, id, &o).map(drop),
            api.open_check(client, f.a, id),
            api.search(client, "site", 50).map(drop),
            api.check_login(client, &o, "alice", "pw", None).map(drop),
            api.save_login(client, &o, f.a, "carol", "pw").map(drop),
            api.update_password(client, f.a, id, &o, "alice", "new"),
        ]
    }

    #[test]
    fn unknown_client_is_unpaired() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "pw");
        let count = records(&f, f.a);
        for (i, r) in every_call(&f, ClientId([7; 16]), id)
            .into_iter()
            .enumerate()
        {
            assert!(
                matches!(r, Err(ConnectedError::Unpaired)),
                "call {i}: {r:?}"
            );
        }
        f.c.clients().remove(f.client).unwrap();
        for (i, r) in every_call(&f, f.client, id).into_iter().enumerate() {
            assert!(
                matches!(r, Err(ConnectedError::Unpaired)),
                "call {i}: {r:?}"
            );
        }
        assert_eq!(records(&f, f.a), count);
    }

    #[test]
    fn locked_core_gives_locked() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "pw");
        let count = records(&f, f.a);
        f.c.lock();
        for (i, r) in every_call(&f, f.client, id).into_iter().enumerate() {
            assert!(matches!(r, Err(ConnectedError::Locked)), "call {i}: {r:?}");
        }
        f.c.unlock(PW).unwrap();
        assert_eq!(records(&f, f.a), count);
    }

    #[test]
    fn search_logins_only_with_limit() {
        let f = fixture();
        for i in 0..60 {
            add_login(&f, f.a, &format!("site {i:02}"), "u", "pw");
        }
        save(&f, f.a, &secret_entry("site secret"));
        add_login(&f, f.b, "site in B", "u", "pw");
        let api = f.c.connected();

        let (items, more) = api.search(f.client, "SITE", 50).unwrap();
        assert_eq!(items.len(), 50);
        assert!(more);
        assert_eq!(items[0].title, "site 00");
        assert_eq!(items[49].title, "site 49");
        let (items, more) = api.search(f.client, "site", 100).unwrap();
        assert_eq!(items.len(), 60);
        assert!(!more);
        assert!(items.iter().all(|i| i.vault == f.a));
        assert!(items.iter().all(|i| i.title.starts_with("site ")));
        let (items, more) = api.search(f.client, "site", 60).unwrap();
        assert_eq!((items.len(), more), (60, false));

        // The username and the URLs are searched too; an empty query has no hits.
        let by_user = add_login(&f, f.a, "zzz", "Alice.Smith", "pw");
        let by_url = save(
            &f,
            f.a,
            &login_entry("yyy", "u", "pw", &["https://bank.example/login"]),
        );
        let api = f.c.connected();
        let (items, _) = api.search(f.client, "alice.s", 50).unwrap();
        assert_eq!(items.iter().map(|i| i.entry).collect::<Vec<_>>(), [by_user]);
        let (items, _) = api.search(f.client, "BANK.example", 50).unwrap();
        assert_eq!(items.iter().map(|i| i.entry).collect::<Vec<_>>(), [by_url]);
        assert_eq!(api.search(f.client, "", 50).unwrap(), (vec![], false));
    }

    #[test]
    fn check_login_cases() {
        let f = fixture();
        let x = add_login(&f, f.a, "X", "alice", "old-x");
        let y = add_login(&f, f.a, "Y", "bob", "pw-y");
        // Vault B is not in the client's set: its Login never counts.
        add_login(&f, f.b, "Z", "alice", "pw-b");
        let api = f.c.connected();
        let o = origin("https://a.example");
        let check = |user: &str, pw: &str, current: Option<&str>| {
            let r = api.check_login(f.client, &o, user, pw, current).unwrap();
            (
                r.status,
                r.items.iter().map(|i| i.entry).collect::<Vec<_>>(),
            )
        };
        use CheckStatus::{Changed, Known, New};

        // (a) the username and its password
        assert_eq!(check("alice", "old-x", None), (Known, vec![]));
        // (b) the username with another password
        assert_eq!(check("alice", "other", None), (Changed, vec![x]));
        // (c) usernames are compared exactly
        assert_eq!(check("Alice", "old-x", None), (New, vec![]));
        // (d) no username; the current password is X's, the new one is already Y's
        assert_eq!(check("", "pw-y", Some("old-x")), (Changed, vec![x]));
        // (e) no username, no current password, a stored password
        assert_eq!(check("", "pw-y", None), (Known, vec![]));
        // (f) no username, an unknown password
        assert_eq!(check("", "unknown", None), (New, vec![]));
        assert_eq!(check("", "unknown", Some("nope")), (New, vec![]));
        // (g) the captured username is trimmed
        assert_eq!(check(" alice ", "old-x", None), (Known, vec![]));
        assert_eq!(check(" alice\t", "other", None), (Changed, vec![x]));
        // B's password is not known here.
        assert_eq!(check("alice", "pw-b", None), (Changed, vec![x]));
        assert_eq!(check("bob", "new", None), (Changed, vec![y]));
        // Another origin has no candidates.
        let other = api
            .check_login(
                f.client,
                &origin("https://b.example"),
                "alice",
                "old-x",
                None,
            )
            .unwrap();
        assert_eq!(other.status, New);
    }

    #[test]
    fn check_login_changed_lists_every_account_of_the_username() {
        let f = fixture();
        let one = add_login(&f, f.a, "One", "alice", "p1");
        let two = add_login(&f, f.a, "Two", "alice", "p2");
        let r =
            f.c.connected()
                .check_login(f.client, &origin("https://a.example"), "alice", "p3", None)
                .unwrap();
        assert_eq!(r.status, CheckStatus::Changed);
        assert_eq!(
            r.items.iter().map(|i| i.entry).collect::<Vec<_>>(),
            [one, two]
        );
    }

    #[test]
    fn save_login_writes_the_login() {
        let f = fixture();
        let mut rx = f.c.events();
        let id =
            f.c.connected()
                .save_login(f.client, &origin("https://a.example"), f.a, "alice", "pw")
                .unwrap();
        assert_eq!(entries_changed(&mut rx), 1);
        let e = f.c.entry().get(f.a, id).unwrap();
        assert_eq!(e.folder, None);
        assert!(e.created_at > 0);
        assert_eq!(
            e.body,
            EntryBody::Login(Login {
                title: "a.example".into(),
                username: "alice".into(),
                password: "pw".into(),
                urls: vec!["https://a.example".into()],
                totp_secret: None,
                notes: String::new(),
            })
        );
        let id =
            f.c.connected()
                .save_login(f.client, &origin("http://x:8080"), f.a, "bob", "pw")
                .unwrap();
        let l = the_login(&f, f.a, id);
        assert_eq!(l.title, "x");
        assert_eq!(l.urls, ["http://x:8080"]);
        // A vault outside the set.
        let count = records(&f, f.b);
        assert!(matches!(
            f.c.connected()
                .save_login(f.client, &origin("https://a.example"), f.b, "c", "pw"),
            Err(ConnectedError::NotFound)
        ));
        assert_eq!(records(&f, f.b), count);
    }

    #[test]
    fn save_after_client_removed_writes_nothing() {
        let f = fixture();
        let count = records(&f, f.a);
        let mut rx = f.c.events();
        f.c.clients().remove(f.client).unwrap();
        assert!(matches!(
            f.c.connected()
                .save_login(f.client, &origin("https://a.example"), f.a, "alice", "pw"),
            Err(ConnectedError::Unpaired)
        ));
        assert_eq!(records(&f, f.a), count);
        assert_eq!(entries_changed(&mut rx), 0);
    }

    #[test]
    fn save_after_vault_removed_from_set_writes_nothing() {
        let f = fixture();
        let count = records(&f, f.a);
        f.c.clients().set_vaults(f.client, &[f.b]).unwrap();
        assert!(matches!(
            f.c.connected()
                .save_login(f.client, &origin("https://a.example"), f.a, "alice", "pw"),
            Err(ConnectedError::NotFound)
        ));
        assert_eq!(records(&f, f.a), count);
    }

    #[test]
    fn update_password_rules() {
        let f = fixture();
        let mut e = login_entry("Site", "alice", "old", &["https://a.example/login"]);
        if let EntryBody::Login(l) = &mut e.body {
            l.notes = "note".into();
            l.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
        }
        let id = save(&f, f.a, &e);
        let secret = save(&f, f.a, &secret_entry("s"));
        let in_b = add_login(&f, f.b, "Site", "alice", "old");
        let before = the_login(&f, f.a, id);
        let api = f.c.connected();
        let a = origin("https://a.example");

        let mut rx = f.c.events();
        api.update_password(f.client, f.a, id, &a, "alice", "new")
            .unwrap();
        assert_eq!(entries_changed(&mut rx), 1);
        let after = the_login(&f, f.a, id);
        assert_eq!(after.password, "new");
        assert_eq!(after.title, before.title);
        assert_eq!(after.username, before.username);
        assert_eq!(after.urls, before.urls);
        assert_eq!(after.notes, before.notes);
        assert_eq!(after.totp_secret, before.totp_secret);

        let count = records(&f, f.a);
        let refuse = |vault, entry, o: &Origin, user: &str| {
            api.update_password(f.client, vault, entry, o, user, "newer")
        };
        assert!(matches!(
            refuse(f.a, id, &origin("https://b.example"), "alice"),
            Err(ConnectedError::Refused)
        ));
        assert!(matches!(
            refuse(f.a, id, &a, "bob"),
            Err(ConnectedError::Changed)
        ));
        assert!(matches!(
            refuse(f.a, id, &a, " alice"),
            Err(ConnectedError::Changed)
        ));
        assert!(matches!(
            refuse(f.a, secret, &a, "alice"),
            Err(ConnectedError::NotFound)
        ));
        assert!(matches!(
            refuse(f.a, EntryId([5; 16]), &a, "alice"),
            Err(ConnectedError::NotFound)
        ));
        let count_b = records(&f, f.b);
        assert!(matches!(
            refuse(f.b, in_b, &a, "alice"),
            Err(ConnectedError::NotFound)
        ));
        assert_eq!(records(&f, f.a), count);
        assert_eq!(records(&f, f.b), count_b);
        assert_eq!(the_login(&f, f.a, id).password, "new");
        assert_eq!(entries_changed(&mut rx), 0);

        f.c.entry().delete(f.a, id).unwrap();
        let count = records(&f, f.a);
        assert!(matches!(
            refuse(f.a, id, &a, "alice"),
            Err(ConnectedError::NotFound)
        ));
        assert_eq!(records(&f, f.a), count);
    }

    #[test]
    fn update_after_concurrent_edit_uses_current_version() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "old");
        let mut e = f.c.entry().get(f.a, id).unwrap();
        if let EntryBody::Login(l) = &mut e.body {
            l.title = "Renamed".into();
        }
        f.c.entry().save(f.a, &e).unwrap();
        f.c.connected()
            .update_password(
                f.client,
                f.a,
                id,
                &origin("https://a.example"),
                "alice",
                "new",
            )
            .unwrap();
        let l = the_login(&f, f.a, id);
        assert_eq!(l.title, "Renamed");
        assert_eq!(l.password, "new");
    }

    #[test]
    fn lock_after_commit_returns_the_committed_result() {
        let f = fixture();
        let a = origin("https://a.example");
        let mut rx = f.c.events();
        f.c.set_test_hook("connected_after_commit", Core::lock);
        let id =
            f.c.connected()
                .save_login(f.client, &a, f.a, "alice", "pw")
                .unwrap();
        assert_eq!(f.c.lock_state(), LockState::Locked);
        assert_eq!(entries_changed(&mut rx), 1);
        f.c.unlock(PW).unwrap();
        assert_eq!(the_login(&f, f.a, id).password, "pw");

        let mut rx = f.c.events();
        f.c.set_test_hook("connected_after_commit", Core::lock);
        f.c.connected()
            .update_password(f.client, f.a, id, &a, "alice", "new")
            .unwrap();
        assert_eq!(f.c.lock_state(), LockState::Locked);
        assert_eq!(entries_changed(&mut rx), 1);
        f.c.unlock(PW).unwrap();
        assert_eq!(the_login(&f, f.a, id).password, "new");
    }

    #[test]
    fn items_sort_by_title_then_vault_name_then_id() {
        let f = fixture();
        f.c.clients().set_vaults(f.client, &[f.a, f.b]).unwrap();
        let in_b = add_login(&f, f.b, "same", "u", "pw");
        let in_a = add_login(&f, f.a, "Same", "u", "pw");
        add_login(&f, f.b, "first", "u", "pw");
        let items =
            f.c.connected()
                .list_matching(f.client, &origin("https://a.example"))
                .unwrap();
        assert_eq!(titles(&items), ["first", "Same", "same"]);
        assert_eq!(items[1].entry, in_a);
        assert_eq!(items[2].entry, in_b);
        assert_eq!(items[2].vault_name, "B");
    }

    #[test]
    fn debug_shows_no_names_or_secrets() {
        let item = LoginItem {
            vault: VaultId([1; 32]),
            vault_name: "Vault".into(),
            entry: EntryId([2; 16]),
            title: "Bank".into(),
            username: "alice".into(),
        };
        let check = LoginCheck {
            status: CheckStatus::Changed,
            items: vec![item],
        };
        let text = format!("{check:?}");
        assert!(!text.contains("alice"), "{text}");
        assert!(!text.contains("Bank"), "{text}");
        let cred = Credential {
            username: Zeroizing::new("alice".into()),
            password: Zeroizing::new("hunter2".into()),
        };
        assert_eq!(format!("{cred:?}"), "Credential(..)");
    }

    #[test]
    fn other_kinds_with_the_origin_are_not_candidates() {
        let f = fixture();
        save(
            &f,
            f.a,
            &Entry::new(EntryBody::Card(Card {
                title: "https://a.example".into(),
                holder: "alice".into(),
                number: "4111".into(),
                expiry: "12/30".into(),
                cvv: "123".into(),
                notes: String::new(),
            })),
        );
        save(&f, f.a, &secret_entry("https://a.example"));
        let r =
            f.c.connected()
                .check_login(f.client, &origin("https://a.example"), "", "123", None)
                .unwrap();
        assert_eq!(r.status, CheckStatus::New);
        let (items, _) = f.c.connected().search(f.client, "a.example", 50).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn cli_client_is_unpaired() {
        let f = fixture();
        let id = add_login(&f, f.a, "Site", "alice", "pw");
        let (cli, _) =
            f.c.clients()
                .create(ClientKind::Cli, "tool", &[f.a])
                .unwrap();
        let count = records(&f, f.a);
        let before = clock(&f);
        for (i, r) in every_call(&f, cli, id).into_iter().enumerate() {
            assert!(
                matches!(r, Err(ConnectedError::Unpaired)),
                "call {i}: {r:?}"
            );
        }
        assert_eq!(records(&f, f.a), count);
        assert_eq!(clock(&f), before);
        assert_eq!(the_login(&f, f.a, id).password, "pw");
    }

    /// Sets a hook that edits the Login `id` of `vault` between the index selection and the
    /// decryption of `check_login`.
    fn edit_after_select(f: &Fixture, vault: VaultId, id: EntryId, edit: fn(&mut Login)) {
        f.c.set_test_hook("check_login_after_select", move |c| {
            let mut e = c.entry().get(vault, id).unwrap();
            let EntryBody::Login(l) = &mut e.body else {
                panic!("not a login");
            };
            edit(l);
            c.entry().save(vault, &e).unwrap();
        });
    }

    #[test]
    fn check_login_uses_the_decrypted_current_urls() {
        let f = fixture();
        let x = add_login(&f, f.a, "X", "alice", "old");
        let a = origin("https://a.example");
        // The index selects X; then an edit moves X to another site with a new password.
        edit_after_select(&f, f.a, x, |l| {
            l.urls = vec!["https://other.example".into()];
            l.password = "new-pw".into();
        });
        let r =
            f.c.connected()
                .check_login(f.client, &a, "alice", "new-pw", None)
                .unwrap();
        assert_eq!((r.status, r.items), (CheckStatus::New, vec![]));
        // The hook ran.
        assert_eq!(the_login(&f, f.a, x).urls, ["https://other.example"]);
        // `credential` matches the decrypted current record too.
        assert!(matches!(
            f.c.connected().credential(f.client, f.a, x, &a),
            Err(ConnectedError::Refused)
        ));
    }

    #[test]
    fn check_login_items_show_the_decrypted_names() {
        let f = fixture();
        let x = add_login(&f, f.a, "X", "alice", "old");
        edit_after_select(&f, f.a, x, |l| l.title = "Renamed".into());
        let r =
            f.c.connected()
                .check_login(
                    f.client,
                    &origin("https://a.example"),
                    "alice",
                    "other",
                    None,
                )
                .unwrap();
        assert_eq!(r.status, CheckStatus::Changed);
        assert_eq!(titles(&r.items), ["Renamed"]);
        assert_eq!(r.items[0].username, "alice");
    }
}
