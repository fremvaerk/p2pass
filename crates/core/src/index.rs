//! The entry index (§4.5): one encrypted row per entry on disk, decrypted into memory on unlock.
//!
//! In memory the index is a plain vector, chosen over an in-memory SQLite FTS table: phase-1
//! vaults are small, and Task 19 measures 10,000 entries. Nothing decrypted is written to disk.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{from_canonical, to_canonical_zeroizing};
use crate::crypto::{LocalKey, aead_open, aead_seal, random_nonce};
use crate::model::{Entry, EntryBody, Kind, required_option};
use crate::{EntryId, Error, PeerId, Result, VaultId};

/// AAD prefix of an index row; the vault id and entry id follow.
const INDEX_AAD: &[u8] = b"p2pass/index/v1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// The decrypted index of every vault. Rows zeroize their strings on drop.
#[derive(Default)]
pub struct Index {
    rows: Vec<IndexRow>,
}

impl Index {
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(crate) fn push(&mut self, row: IndexRow) {
        self.rows.push(row);
    }

    /// Replaces the row of `(row.vault, row.entry_id)`, or adds it.
    pub(crate) fn upsert(&mut self, row: IndexRow) {
        match self
            .rows
            .iter_mut()
            .find(|r| r.vault == row.vault && r.entry_id == row.entry_id)
        {
            Some(old) => *old = row,
            None => self.rows.push(row),
        }
    }

    pub(crate) fn rows(&self) -> &[IndexRow] {
        &self.rows
    }

    /// Drops every row of `vault` from memory (Leave). The strings zeroize as the rows drop.
    pub(crate) fn remove_vault(&mut self, vault: VaultId) {
        self.rows.retain(|r| r.vault != vault);
    }
}

/// What search shows of one entry (§4.5): never a field value. A `Folder` row's title is its
/// name; `field_names` is set only for `Secret`.
#[derive(Clone, PartialEq, Eq)]
pub struct IndexRow {
    pub vault: VaultId,
    pub entry_id: EntryId,
    pub kind: Kind,
    pub title: Zeroizing<String>,
    pub username: Option<Zeroizing<String>>,
    pub urls: Vec<Zeroizing<String>>,
    pub rp_id: Option<Zeroizing<String>>,
    pub folder: Option<EntryId>,
    pub field_names: Vec<Zeroizing<String>>,
    pub deleted: bool,
    /// `(wall_ms, counter, author)` of the record this row shows (the `lww::HeadMap` order).
    pub version: (u64, u32, PeerId),
}

impl IndexRow {
    /// The row that shows `entry` at `version`. `username` and `urls` come from a `Login`,
    /// `rp_id` from a `Passkey`, `field_names` from a `Secret` (names only, never values).
    pub(crate) fn from_entry(vault: VaultId, entry: &Entry, version: (u64, u32, PeerId)) -> Self {
        let z = |s: &str| Zeroizing::new(s.to_owned());
        let (username, urls, rp_id, field_names) = match &entry.body {
            EntryBody::Login(b) => (
                Some(z(&b.username)),
                b.urls.iter().map(|u| z(u)).collect(),
                None,
                vec![],
            ),
            EntryBody::Passkey(b) => (None, vec![], Some(z(&b.rp_id)), vec![]),
            EntryBody::Secret(b) => (
                None,
                vec![],
                None,
                b.fields.iter().map(|f| z(&f.name)).collect(),
            ),
            _ => (None, vec![], None, vec![]),
        };
        IndexRow {
            vault,
            entry_id: entry.entry_id,
            kind: entry.kind(),
            title: z(entry.body.title()),
            username,
            urls,
            rp_id,
            folder: entry.folder,
            field_names,
            deleted: entry.deleted,
            version,
        }
    }
}

impl std::fmt::Debug for IndexRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexRow")
            .field("vault", &self.vault)
            .field("entry_id", &self.entry_id)
            .field("kind", &self.kind)
            .field("deleted", &self.deleted)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// The encrypted form of a row. The vault and entry ids are not in it: the AAD binds them.
#[derive(Serialize)]
struct RowOut<'a> {
    kind: u8,
    title: &'a str,
    username: Option<&'a str>,
    urls: Vec<&'a str>,
    rp_id: Option<&'a str>,
    folder: Option<EntryId>,
    field_names: Vec<&'a str>,
    deleted: bool,
    version: (u64, u32, PeerId),
}

#[derive(Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
struct RowIn {
    kind: u8,
    title: String,
    #[serde(deserialize_with = "required_option")]
    username: Option<String>,
    urls: Vec<String>,
    #[serde(deserialize_with = "required_option")]
    rp_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    #[zeroize(skip)]
    folder: Option<EntryId>,
    field_names: Vec<String>,
    deleted: bool,
    #[zeroize(skip)]
    version: (u64, u32, PeerId),
}

fn strs(v: &[Zeroizing<String>]) -> Vec<&str> {
    v.iter().map(|s| s.as_str()).collect()
}

fn row_aad(vault: VaultId, entry: EntryId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(INDEX_AAD.len() + 32 + 16);
    aad.extend_from_slice(INDEX_AAD);
    aad.extend_from_slice(&vault.0);
    aad.extend_from_slice(&entry.0);
    aad
}

/// `nonce(24) || XChaCha20-Poly1305(local_key, nonce, canonical(row),
/// "p2pass/index/v1" || vault_id || entry_id)` with a fresh random nonce.
pub(crate) fn seal_row(lk: &LocalKey, row: &IndexRow) -> Result<Vec<u8>> {
    let pt = to_canonical_zeroizing(&RowOut {
        kind: row.kind.as_u8(),
        title: &row.title,
        username: row.username.as_deref().map(String::as_str),
        urls: strs(&row.urls),
        rp_id: row.rp_id.as_deref().map(String::as_str),
        folder: row.folder,
        field_names: strs(&row.field_names),
        deleted: row.deleted,
        version: row.version,
    })?;
    let nonce = random_nonce();
    let ct = aead_seal(
        lk.as_bytes(),
        &nonce,
        &pt,
        &row_aad(row.vault, row.entry_id),
    );
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Reverses `seal_row`. A wrong key, a row moved to another vault or entry, or damage is
/// `Error::Crypto`; a plaintext that is not a row is `Error::Schema`.
pub(crate) fn open_row(
    lk: &LocalKey,
    vault: VaultId,
    entry: EntryId,
    blob: &[u8],
) -> Result<IndexRow> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Crypto);
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Crypto)?;
    let pt = aead_open(lk.as_bytes(), nonce, ct, &row_aad(vault, entry))?;
    let mut row: RowIn = from_canonical(&pt)?;
    let Some(kind) = Kind::from_u8(row.kind) else {
        row.zeroize();
        return Err(Error::Schema("unknown kind in index row".into()));
    };
    let z = |v: Vec<String>| v.into_iter().map(Zeroizing::new).collect();
    Ok(IndexRow {
        vault,
        entry_id: entry,
        kind,
        title: Zeroizing::new(row.title),
        username: row.username.map(Zeroizing::new),
        urls: z(row.urls),
        rp_id: row.rp_id.map(Zeroizing::new),
        folder: row.folder,
        field_names: z(row.field_names),
        deleted: row.deleted,
        version: row.version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lk() -> LocalKey {
        LocalKey::from_bytes([7; 32])
    }

    fn row() -> IndexRow {
        IndexRow {
            vault: VaultId([1; 32]),
            entry_id: EntryId([2; 16]),
            kind: Kind::Login,
            title: Zeroizing::new("CANARY-title".into()),
            username: Some(Zeroizing::new("CANARY-user".into())),
            urls: vec![Zeroizing::new("https://example.com".into())],
            rp_id: None,
            folder: Some(EntryId([3; 16])),
            field_names: vec![],
            deleted: false,
            version: (1_700_000_000_000, 4, PeerId([5; 32])),
        }
    }

    #[test]
    fn seal_open_roundtrip() {
        let r = row();
        let blob = seal_row(&lk(), &r).unwrap();
        assert_eq!(open_row(&lk(), r.vault, r.entry_id, &blob).unwrap(), r);
        let mut secret = row();
        secret.kind = Kind::Secret;
        secret.username = None;
        secret.urls.clear();
        secret.folder = None;
        secret.field_names = vec![Zeroizing::new("access_key_id".into())];
        secret.deleted = true;
        let blob = seal_row(&lk(), &secret).unwrap();
        assert_eq!(
            open_row(&lk(), secret.vault, secret.entry_id, &blob).unwrap(),
            secret
        );
    }

    #[test]
    fn blob_has_no_plaintext_and_fresh_nonce() {
        let a = seal_row(&lk(), &row()).unwrap();
        let b = seal_row(&lk(), &row()).unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        assert!(!a.windows(6).any(|w| w == b"CANARY"));
    }

    #[test]
    fn row_bound_to_vault_entry_and_key() {
        let r = row();
        let blob = seal_row(&lk(), &r).unwrap();
        let other_entry = EntryId([9; 16]);
        assert!(matches!(
            open_row(&lk(), r.vault, other_entry, &blob),
            Err(Error::Crypto)
        ));
        assert!(matches!(
            open_row(&lk(), VaultId([9; 32]), r.entry_id, &blob),
            Err(Error::Crypto)
        ));
        let wrong = LocalKey::from_bytes([8; 32]);
        assert!(matches!(
            open_row(&wrong, r.vault, r.entry_id, &blob),
            Err(Error::Crypto)
        ));
        for short in [&blob[..0], &blob[..NONCE_LEN + TAG_LEN - 1]] {
            assert!(matches!(
                open_row(&lk(), r.vault, r.entry_id, short),
                Err(Error::Crypto)
            ));
        }
    }

    #[test]
    fn non_row_plaintext_is_schema_error() {
        let (v, e) = (VaultId([1; 32]), EntryId([2; 16]));
        let nonce = [0u8; NONCE_LEN];
        let seal = |pt: &[u8]| {
            let mut blob = nonce.to_vec();
            blob.extend(aead_seal(lk().as_bytes(), &nonce, pt, &row_aad(v, e)));
            blob
        };
        assert!(matches!(
            open_row(&lk(), v, e, &seal(b"\x01")),
            Err(Error::Schema(_))
        ));
        // A well-formed row with an unknown kind number.
        let mut out = crate::codec::to_canonical(&RowOut {
            kind: 99,
            title: "t",
            username: None,
            urls: vec![],
            rp_id: None,
            folder: None,
            field_names: vec![],
            deleted: false,
            version: (0, 0, PeerId([0; 32])),
        })
        .unwrap();
        assert!(matches!(
            open_row(&lk(), v, e, &seal(&out)),
            Err(Error::Schema(_))
        ));
        out.zeroize();
    }

    #[test]
    fn debug_hides_titles_and_usernames() {
        let text = format!("{:?}", row());
        assert!(!text.contains("CANARY"), "{text}");
        assert!(!text.contains("example.com"), "{text}");
    }

    #[test]
    fn upsert_replaces_row_of_same_entry() {
        let mut index = Index::default();
        index.upsert(row());
        let mut newer = row();
        newer.title = Zeroizing::new("newer".into());
        index.upsert(newer.clone());
        let mut other = row();
        other.entry_id = EntryId([7; 16]);
        index.upsert(other.clone());
        assert_eq!(index.rows(), [newer, other]);
    }

    #[test]
    fn row_from_secret_has_field_names_not_values() {
        use crate::model::{Secret, SecretField, SecretValue};
        let entry = Entry::new(EntryBody::Secret(Secret {
            title: "aws-prod".into(),
            fields: vec![SecretField {
                name: "access_key_id".into(),
                value: SecretValue::Text("CANARY-value".into()),
                concealed: true,
            }],
            notes: "CANARY-notes".into(),
            confirm_on_use: false,
        }));
        let v = (1, 2, PeerId([3; 32]));
        let r = IndexRow::from_entry(VaultId([1; 32]), &entry, v);
        assert_eq!(
            (r.kind, r.title.as_str(), r.version),
            (Kind::Secret, "aws-prod", v)
        );
        assert_eq!(r.field_names, [Zeroizing::new("access_key_id".to_string())]);
        assert!(r.username.is_none() && r.urls.is_empty() && r.rp_id.is_none());
        // No field value or note reaches the row, in memory or sealed.
        let blob = seal_row(&lk(), &r).unwrap();
        let back = open_row(&lk(), r.vault, r.entry_id, &blob).unwrap();
        assert_eq!(back, r);
        let shown = [&r.title, &r.field_names[0]];
        assert!(shown.iter().all(|s| !s.contains("CANARY")));
    }

    #[test]
    fn index_holds_rows() {
        let mut index = Index::default();
        assert!(index.is_empty());
        index.push(row());
        assert_eq!(index.len(), 1);
        assert_eq!(index.rows()[0], row());
    }
}
