//! Entry model (§4.3). One entry is one encrypted record; the per-kind structs are the
//! `fields` of the plaintext. Every struct refuses unknown fields and has no defaults, so a
//! missing field is a schema error (SQ7). Secret-bearing structs zeroize on drop and print
//! redacted in `Debug`.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{EntryId, PeerId};

/// Serde helpers that accept and produce only CBOR byte strings (never an array of integers).
pub(crate) mod bstr {
    use std::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
        }
        d.deserialize_bytes(V)
    }
}

/// Makes an `Option` field required: a missing key is an error, not `None`.
pub(crate) fn required_option<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

const REDACTED: &str = "<redacted>";

/// The vault's own metadata record (fixed id `EntryId::VAULT_META`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct VaultMeta {
    pub name: String,
    #[zeroize(skip)]
    pub created_by: PeerId,
    pub created_at: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Folder {
    pub name: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub title: String,
    pub username: String,
    pub password: String,
    pub urls: Vec<String>,
    #[serde(deserialize_with = "required_option")]
    pub totp_secret: Option<String>,
    pub notes: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SshKey {
    pub title: String,
    pub private_key_pem: String,
    pub public_key: String,
    pub comment: String,
    pub confirm_on_use: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub title: String,
    pub holder: String,
    pub number: String,
    pub expiry: String,
    pub cvv: String,
    pub notes: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub company: String,
    pub address_line1: String,
    pub address_line2: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub phone: String,
    pub email: String,
    pub notes: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Passkey {
    pub rp_id: String,
    pub rp_name: String,
    #[serde(with = "bstr")]
    pub user_handle: Vec<u8>,
    pub user_name: String,
    #[serde(with = "bstr")]
    pub credential_id: Vec<u8>,
    /// COSE key.
    #[serde(with = "bstr")]
    pub private_key: Vec<u8>,
    pub created_at: u64,
}

/// Externally tagged: `{"Text": "..."}` or `{"Bytes": h'..'}`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub enum SecretValue {
    Text(String),
    Bytes(#[serde(with = "bstr")] Vec<u8>),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SecretField {
    pub name: String,
    pub value: SecretValue,
    pub concealed: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub title: String,
    pub fields: Vec<SecretField>,
    pub notes: String,
    pub confirm_on_use: bool,
}

impl fmt::Debug for VaultMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultMeta")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Folder").field("name", &self.name).finish()
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("title", &self.title)
            .field("password", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKey")
            .field("title", &self.title)
            .field("private_key_pem", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Card")
            .field("title", &self.title)
            .field("number", &REDACTED)
            .field("cvv", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("private_key", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => write!(f, "Text({REDACTED})"),
            Self::Bytes(_) => write!(f, "Bytes({REDACTED})"),
        }
    }
}

impl fmt::Debug for SecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretField")
            .field("name", &self.name)
            .field("value", &self.value)
            .field("concealed", &self.concealed)
            .finish()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("title", &self.title)
            .field("fields", &self.fields)
            .finish_non_exhaustive()
    }
}

/// The kind of an entry. The numbers are part of the plaintext format (§4.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Kind {
    VaultMeta,
    Folder,
    Login,
    SshKey,
    Card,
    Identity,
    Passkey,
    Secret,
}

impl Kind {
    pub fn as_u8(self) -> u8 {
        match self {
            Kind::VaultMeta => 0,
            Kind::Folder => 1,
            Kind::Login => 2,
            Kind::SshKey => 3,
            Kind::Card => 4,
            Kind::Identity => 5,
            Kind::Passkey => 6,
            Kind::Secret => 7,
        }
    }

    pub fn from_u8(n: u8) -> Option<Kind> {
        Some(match n {
            0 => Kind::VaultMeta,
            1 => Kind::Folder,
            2 => Kind::Login,
            3 => Kind::SshKey,
            4 => Kind::Card,
            5 => Kind::Identity,
            6 => Kind::Passkey,
            7 => Kind::Secret,
            _ => return None,
        })
    }
}

/// The per-kind part of an entry.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EntryBody {
    VaultMeta(VaultMeta),
    Folder(Folder),
    Login(Login),
    SshKey(SshKey),
    Card(Card),
    Identity(Identity),
    Passkey(Passkey),
    Secret(Secret),
}

impl EntryBody {
    pub fn kind(&self) -> Kind {
        match self {
            EntryBody::VaultMeta(_) => Kind::VaultMeta,
            EntryBody::Folder(_) => Kind::Folder,
            EntryBody::Login(_) => Kind::Login,
            EntryBody::SshKey(_) => Kind::SshKey,
            EntryBody::Card(_) => Kind::Card,
            EntryBody::Identity(_) => Kind::Identity,
            EntryBody::Passkey(_) => Kind::Passkey,
            EntryBody::Secret(_) => Kind::Secret,
        }
    }

    /// The display title: a folder or vault name, a passkey's relying party id, else `title`.
    pub fn title(&self) -> &str {
        match self {
            EntryBody::VaultMeta(b) => &b.name,
            EntryBody::Folder(b) => &b.name,
            EntryBody::Passkey(b) => &b.rp_id,
            EntryBody::Login(b) => &b.title,
            EntryBody::SshKey(b) => &b.title,
            EntryBody::Card(b) => &b.title,
            EntryBody::Identity(b) => &b.title,
            EntryBody::Secret(b) => &b.title,
        }
    }
}

/// One vault entry. Times are unix milliseconds and informational only.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub entry_id: EntryId,
    pub folder: Option<EntryId>,
    pub created_at: u64,
    pub updated_at: u64,
    pub deleted: bool,
    pub body: EntryBody,
}

impl Entry {
    /// A new entry with a random id, no folder and zero times (the save path stamps them).
    pub fn new(body: EntryBody) -> Entry {
        Entry {
            entry_id: EntryId::random(),
            folder: None,
            created_at: 0,
            updated_at: 0,
            deleted: false,
            body,
        }
    }

    pub fn kind(&self) -> Kind {
        self.body.kind()
    }
}
