//! Connected apps (design 2026-11-19 §4.3): a browser or a command-line tool that holds a token
//! and may read the vaults the user chose. The store keeps only BLAKE3 of the token.

use std::collections::BTreeSet;
use std::fmt;

use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::core::{Core, CoreEvent};
use crate::store::Store;
use crate::{Error, Result, VaultId};

/// The longest label in UTF-8 bytes.
pub const LABEL_LIMIT: usize = 64;

/// The id of a connected app.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub [u8; 16]);

impl ClientId {
    /// Lowercase hex form.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parses exactly 32 lowercase hex characters.
    pub fn from_hex(s: &str) -> Option<ClientId> {
        decode_lower_hex::<16>(s).map(ClientId)
    }
}

/// Shows the first 8 hex characters only.
impl fmt::Debug for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientId({})", hex::encode(&self.0[..4]))
    }
}

fn decode_lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// What kind of app a client is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClientKind {
    Browser,
    Cli,
}

impl ClientKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ClientKind::Browser => "Browser",
            ClientKind::Cli => "Cli",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<ClientKind> {
        match s {
            "Browser" => Some(ClientKind::Browser),
            "Cli" => Some(ClientKind::Cli),
            _ => None,
        }
    }
}

/// The secret that proves a client. It is wiped on drop and never shown in `Debug`.
pub struct ClientToken(Zeroizing<[u8; 32]>);

impl ClientToken {
    /// A new random token.
    pub fn random() -> ClientToken {
        let mut b = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *b);
        ClientToken(b)
    }

    /// 64 lowercase hex characters.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.0))
    }

    /// Parses exactly 64 lowercase hex characters.
    pub fn from_hex(s: &str) -> Option<ClientToken> {
        decode_lower_hex::<32>(s).map(|b| ClientToken(Zeroizing::new(b)))
    }

    fn hash(&self) -> [u8; 32] {
        *blake3::hash(&*self.0).as_bytes()
    }
}

impl fmt::Debug for ClientToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientToken(..)")
    }
}

/// A connected app, as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInfo {
    pub id: ClientId,
    pub kind: ClientKind,
    pub label: String,
    /// The vaults this client may use.
    pub vaults: BTreeSet<VaultId>,
    /// Creation time in ms since the Unix epoch (the core clock).
    pub created_at: u64,
}

/// The connected apps; `Core::clients()`.
pub struct ClientApi<'a> {
    core: &'a Core,
}

impl Core {
    pub fn clients(&self) -> ClientApi<'_> {
        ClientApi { core: self }
    }
}

impl ClientApi<'_> {
    /// Adds a client with `vaults` and returns its id and token. Needs the unlocked state
    /// (`Error::Locked`). `Error::Schema` for an empty label or one over [`LABEL_LIMIT`] bytes.
    /// `Error::NotFound` for a vault this session cannot read. Sends `ClientsChanged`.
    pub fn create(
        &self,
        kind: ClientKind,
        label: &str,
        vaults: &[VaultId],
    ) -> Result<(ClientId, ClientToken)> {
        if label.is_empty() || label.len() > LABEL_LIMIT {
            return Err(Error::Schema(format!(
                "a client label has 1 to {LABEL_LIMIT} bytes"
            )));
        }
        let set: BTreeSet<VaultId> = vaults.iter().copied().collect();
        let mut id = ClientId([0u8; 16]);
        OsRng.fill_bytes(&mut id.0);
        let token = ClientToken::random();
        let hash = token.hash();
        let now = self.core.now_ms();
        self.write_readable(&set, |tx| {
            Store::insert_client(tx, id, kind, label, &hash, now, &set)
        })?;
        Ok((id, token))
    }

    /// The client that holds `token`. Works while locked.
    pub fn find(&self, token: &ClientToken) -> Result<Option<ClientInfo>> {
        self.core.store().client_by_hash(&token.hash())
    }

    /// The client with this id. Works while locked.
    pub fn get(&self, client: ClientId) -> Result<Option<ClientInfo>> {
        self.core.store().client_by_id(client)
    }

    /// Every client, sorted by `created_at`, then id. Works while locked.
    pub fn list(&self) -> Result<Vec<ClientInfo>> {
        self.core.store().list_clients()
    }

    /// Replaces the vault set of `client`. Needs the unlocked state. `Error::NotFound` for an
    /// unknown client or a vault this session cannot read. Sends `ClientsChanged`.
    pub fn set_vaults(&self, client: ClientId, vaults: &[VaultId]) -> Result<()> {
        let set: BTreeSet<VaultId> = vaults.iter().copied().collect();
        self.write_readable(&set, |tx| Store::replace_client_vaults(tx, client, &set))
    }

    /// Deletes `client`; its token stops working. `Error::NotFound` for an unknown client.
    /// Sends `ClientsChanged`.
    pub fn remove(&self, client: ClientId) -> Result<()> {
        // No unlocked state is needed, so no epoch check can hide the commit.
        self.core
            .store()
            .tx(|tx| Store::delete_client(tx, client))?;
        self.core.broadcast(CoreEvent::ClientsChanged);
        Ok(())
    }

    /// Runs `f` in one store transaction after it checked that this session reads every vault
    /// of `vaults`. The store mutex is held, as in `Core::commit_writes`.
    ///
    /// After the commit it sends `ClientsChanged` (the store mutex is free by then). A lock
    /// that comes after the commit does not turn the result into `Locked`: the change is
    /// stored, so the call returns `Ok` and the event is sent exactly once. `Locked` means
    /// nothing was written.
    fn write_readable(
        &self,
        vaults: &BTreeSet<VaultId>,
        f: impl FnOnce(&rusqlite::Transaction) -> Result<()>,
    ) -> Result<()> {
        let core = self.core;
        let mut committed = false;
        let out = core.with_unlocked(|u| {
            let mut store = core.store();
            if !core.is_live(u) {
                return Err(Error::Locked);
            }
            {
                let keys = u.vault_keys();
                if vaults.iter().any(|v| !keys.contains_key(v)) {
                    return Err(Error::NotFound);
                }
            }
            store.tx(f)?;
            committed = true;
            drop(store);
            core.test_hook("clients_after_commit");
            core.broadcast(CoreEvent::ClientsChanged);
            Ok(())
        });
        if committed { Ok(()) } else { out }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::core_in;

    const PW: &str = "correct horse";

    fn setup() -> (tempfile::TempDir, Core, VaultId) {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        let v = c.vault().create("Work").unwrap();
        (dir, c, v)
    }

    fn drain(rx: &mut tokio::sync::broadcast::Receiver<CoreEvent>) -> usize {
        let mut n = 0;
        while let Ok(e) = rx.try_recv() {
            if matches!(e, CoreEvent::ClientsChanged) {
                n += 1;
            }
        }
        n
    }

    #[test]
    fn create_find_list_set_remove() {
        let (_d, c, v) = setup();
        let (id, token) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[v])
            .unwrap();
        let found = c.clients().find(&token).unwrap().unwrap();
        assert_eq!(found.id, id);
        assert_eq!(found.kind, ClientKind::Browser);
        assert_eq!(found.label, "Chrome");
        assert_eq!(found.vaults, BTreeSet::from([v]));
        assert_eq!(c.clients().get(id).unwrap().unwrap(), found);
        assert_eq!(c.clients().list().unwrap(), vec![found]);
        c.clients().set_vaults(id, &[]).unwrap();
        assert!(c.clients().find(&token).unwrap().unwrap().vaults.is_empty());
        c.clients().remove(id).unwrap();
        assert!(c.clients().find(&token).unwrap().is_none());
        assert!(matches!(c.clients().remove(id), Err(Error::NotFound)));
        assert!(matches!(
            c.clients().set_vaults(id, &[]),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn create_refuses_long_or_empty_label() {
        let (_d, c, v) = setup();
        let long = "a".repeat(65);
        assert!(matches!(
            c.clients().create(ClientKind::Browser, &long, &[v]),
            Err(Error::Schema(_))
        ));
        assert!(matches!(
            c.clients().create(ClientKind::Browser, "", &[v]),
            Err(Error::Schema(_))
        ));
        let ok = "a".repeat(64);
        c.clients().create(ClientKind::Browser, &ok, &[v]).unwrap();
    }

    #[test]
    fn create_needs_unlock() {
        let (_d, c, v) = setup();
        c.lock();
        assert!(matches!(
            c.clients().create(ClientKind::Browser, "Chrome", &[v]),
            Err(Error::Locked)
        ));
        assert!(c.clients().list().unwrap().is_empty());
    }

    #[test]
    fn find_works_while_locked() {
        let (_d, c, v) = setup();
        let (id, token) = c.clients().create(ClientKind::Cli, "tool", &[v]).unwrap();
        c.lock();
        assert_eq!(c.clients().find(&token).unwrap().unwrap().id, id);
        assert_eq!(c.clients().get(id).unwrap().unwrap().kind, ClientKind::Cli);
        assert_eq!(c.clients().list().unwrap().len(), 1);
    }

    #[test]
    fn token_is_stored_hashed() {
        let (d, c, v) = setup();
        let (_, token) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[v])
            .unwrap();
        let conn = rusqlite::Connection::open(d.path().join("p2pass.db")).unwrap();
        let cells: Vec<Vec<u8>> = conn
            .prepare("SELECT token_hash FROM clients")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(cells.len(), 1);
        assert_ne!(cells[0], token.0.to_vec());
        assert_eq!(cells[0], token.hash().to_vec());
        // No other cell holds the token bytes or its hex.
        let (label, id): (String, Vec<u8>) = conn
            .query_row("SELECT label, client_id FROM clients", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_ne!(label.as_bytes(), token.0.as_slice());
        assert_ne!(id, token.0.to_vec());
    }

    #[test]
    fn unknown_vault_is_refused() {
        let (_d, c, v) = setup();
        let ghost = VaultId([9; 32]);
        assert!(matches!(
            c.clients().create(ClientKind::Browser, "Chrome", &[ghost]),
            Err(Error::NotFound)
        ));
        assert!(c.clients().list().unwrap().is_empty());
        let (id, _) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[v])
            .unwrap();
        assert!(matches!(
            c.clients().set_vaults(id, &[v, ghost]),
            Err(Error::NotFound)
        ));
        assert_eq!(
            c.clients().get(id).unwrap().unwrap().vaults,
            BTreeSet::from([v])
        );
    }

    #[test]
    fn leave_vault_removes_acl_rows_and_broadcasts() {
        let (_d, c, v) = setup();
        let (_, token) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[v])
            .unwrap();
        let mut rx = c.events();
        c.leave_vault(v).unwrap();
        assert!(c.clients().find(&token).unwrap().unwrap().vaults.is_empty());
        let mut seen = vec![];
        while let Ok(e) = rx.try_recv() {
            seen.push(e);
        }
        let vc = seen
            .iter()
            .position(|e| matches!(e, CoreEvent::VaultsChanged))
            .unwrap();
        let cc = seen
            .iter()
            .position(|e| matches!(e, CoreEvent::ClientsChanged))
            .unwrap();
        assert!(vc < cc);
    }

    #[test]
    fn client_change_events() {
        let (_d, c, v) = setup();
        let mut rx = c.events();
        let (id, _) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[v])
            .unwrap();
        assert_eq!(drain(&mut rx), 1);
        c.clients().set_vaults(id, &[]).unwrap();
        assert_eq!(drain(&mut rx), 1);
        c.clients().remove(id).unwrap();
        assert_eq!(drain(&mut rx), 1);
    }

    #[test]
    fn token_and_id_text_forms() {
        let t = ClientToken::random();
        assert_eq!(format!("{t:?}"), "ClientToken(..)");
        let hex = t.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(ClientToken::from_hex(&hex).is_some());
        assert!(ClientToken::from_hex(&hex.to_uppercase()).is_none());
        assert!(ClientToken::from_hex(&hex[..62]).is_none());
        let id = ClientId([0xab; 16]);
        assert_eq!(format!("{id:?}"), "ClientId(abababab)");
        assert_eq!(ClientId::from_hex(&id.to_hex()), Some(id));
    }

    #[test]
    fn lock_after_commit_still_returns_ok_and_sends_one_event() {
        let (_d, c, v) = setup();
        let mut rx = c.events();
        c.set_test_hook("clients_after_commit", Core::lock);
        let (id, token) = c
            .clients()
            .create(ClientKind::Browser, "Chrome", &[v])
            .unwrap();
        assert!((c.lock_state() == crate::LockState::Locked));
        assert_eq!(c.clients().find(&token).unwrap().unwrap().id, id);
        assert_eq!(drain(&mut rx), 1);

        c.unlock(PW).unwrap();
        let mut rx = c.events();
        c.set_test_hook("clients_after_commit", Core::lock);
        c.clients().set_vaults(id, &[]).unwrap();
        assert!((c.lock_state() == crate::LockState::Locked));
        assert!(c.clients().get(id).unwrap().unwrap().vaults.is_empty());
        assert_eq!(drain(&mut rx), 1);
    }
}
