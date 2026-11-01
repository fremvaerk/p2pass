//! Plaintext encoding and the one strict validator (§4.3, §4.4).
//!
//! Plaintext = canonical CBOR of
//! `{ format: 1, kind, entry: { entry_id, folder, created_at, updated_at, deleted, fields } }`.
//! `kind` appears once; decoding picks the struct for `fields` from it. The same
//! `decode_plaintext` is used for a local save, at ingest/unlock and in an index rebuild.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::codec::{ValueGuard, from_canonical, to_canonical_zeroizing};
use crate::model::{Entry, EntryBody, Kind, required_option};
use crate::{EntryId, Error, Result};

/// Plaintext format version.
const FORMAT: u8 = 1;
/// Longest title, vault name or folder name, in UTF-8 bytes (§4.3).
pub const NAME_LIMIT: usize = 512;
/// Longest `Secret` field name, in UTF-8 bytes (§4.3).
pub const FIELD_NAME_LIMIT: usize = 128;

#[derive(Serialize)]
#[serde(untagged)]
enum FieldsRef<'a> {
    VaultMeta(&'a crate::model::VaultMeta),
    Folder(&'a crate::model::Folder),
    Login(&'a crate::model::Login),
    SshKey(&'a crate::model::SshKey),
    Card(&'a crate::model::Card),
    Identity(&'a crate::model::Identity),
    Passkey(&'a crate::model::Passkey),
    Secret(&'a crate::model::Secret),
}

#[derive(Serialize)]
struct EntryOut<'a> {
    entry_id: EntryId,
    folder: Option<EntryId>,
    created_at: u64,
    updated_at: u64,
    deleted: bool,
    fields: FieldsRef<'a>,
}

#[derive(Serialize)]
struct PlaintextOut<'a> {
    format: u8,
    kind: u8,
    entry: EntryOut<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryIn {
    entry_id: EntryId,
    #[serde(deserialize_with = "required_option")]
    folder: Option<EntryId>,
    created_at: u64,
    updated_at: u64,
    deleted: bool,
    fields: ValueGuard,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaintextIn {
    format: u8,
    kind: u8,
    entry: EntryIn,
}

/// Canonical CBOR plaintext of an entry. Does not validate: callers run `validate` first.
pub fn encode_plaintext(e: &Entry) -> Result<Zeroizing<Vec<u8>>> {
    let fields = match &e.body {
        EntryBody::VaultMeta(b) => FieldsRef::VaultMeta(b),
        EntryBody::Folder(b) => FieldsRef::Folder(b),
        EntryBody::Login(b) => FieldsRef::Login(b),
        EntryBody::SshKey(b) => FieldsRef::SshKey(b),
        EntryBody::Card(b) => FieldsRef::Card(b),
        EntryBody::Identity(b) => FieldsRef::Identity(b),
        EntryBody::Passkey(b) => FieldsRef::Passkey(b),
        EntryBody::Secret(b) => FieldsRef::Secret(b),
    };
    let out = PlaintextOut {
        format: FORMAT,
        kind: e.kind().as_u8(),
        entry: EntryOut {
            entry_id: e.entry_id,
            folder: e.folder,
            created_at: e.created_at,
            updated_at: e.updated_at,
            deleted: e.deleted,
            fields,
        },
    };
    to_canonical_zeroizing(&out)
}

/// Decodes `fields` into the struct of `kind`. The error never carries serde's text, which can
/// quote a secret value; it is stored in plaintext when a record is quarantined.
fn fields_as<T: serde::de::DeserializeOwned>(v: &ValueGuard, kind: Kind) -> Result<T> {
    v.0.deserialized()
        .map_err(|_| Error::Schema(format!("entry fields do not match kind {kind:?}")))
}

/// Strict decode followed by `validate`. Every failure is `Error::Schema`.
pub fn decode_plaintext(b: &[u8]) -> Result<Entry> {
    let p: PlaintextIn = from_canonical(b)?;
    if p.format != FORMAT {
        return Err(Error::Schema(format!(
            "unsupported plaintext format {}",
            p.format
        )));
    }
    let kind = Kind::from_u8(p.kind)
        .ok_or_else(|| Error::Schema(format!("unknown entry kind {}", p.kind)))?;
    let body = match kind {
        Kind::VaultMeta => EntryBody::VaultMeta(fields_as(&p.entry.fields, kind)?),
        Kind::Folder => EntryBody::Folder(fields_as(&p.entry.fields, kind)?),
        Kind::Login => EntryBody::Login(fields_as(&p.entry.fields, kind)?),
        Kind::SshKey => EntryBody::SshKey(fields_as(&p.entry.fields, kind)?),
        Kind::Card => EntryBody::Card(fields_as(&p.entry.fields, kind)?),
        Kind::Identity => EntryBody::Identity(fields_as(&p.entry.fields, kind)?),
        Kind::Passkey => EntryBody::Passkey(fields_as(&p.entry.fields, kind)?),
        Kind::Secret => EntryBody::Secret(fields_as(&p.entry.fields, kind)?),
    };
    let e = Entry {
        entry_id: p.entry.entry_id,
        folder: p.entry.folder,
        created_at: p.entry.created_at,
        updated_at: p.entry.updated_at,
        deleted: p.entry.deleted,
        body,
    };
    validate(&e)?;
    Ok(e)
}

fn check_len(what: &str, s: &str, limit: usize) -> Result<()> {
    if s.len() > limit {
        return Err(Error::Schema(format!(
            "{what} is {} bytes, limit is {limit}",
            s.len()
        )));
    }
    Ok(())
}

/// The one validator (§4.3): name limits in UTF-8 bytes, `Secret` field names non-empty and
/// unique, no folder on a `Folder` or `VaultMeta`. A `folder` that points at nothing is valid.
/// A `VaultMeta` body has the fixed id `EntryId::VAULT_META`, and no other kind may use it.
pub fn validate(e: &Entry) -> Result<()> {
    if matches!(e.body, EntryBody::VaultMeta(_)) != (e.entry_id == crate::EntryId::VAULT_META) {
        return Err(Error::Schema("entry id does not fit the entry kind".into()));
    }
    match &e.body {
        EntryBody::VaultMeta(b) => {
            check_len("vault name", &b.name, NAME_LIMIT)?;
            no_folder(e, "vault metadata")?;
        }
        EntryBody::Folder(b) => {
            check_len("folder name", &b.name, NAME_LIMIT)?;
            no_folder(e, "a folder")?;
        }
        EntryBody::Login(b) => check_len("title", &b.title, NAME_LIMIT)?,
        EntryBody::SshKey(b) => check_len("title", &b.title, NAME_LIMIT)?,
        EntryBody::Card(b) => check_len("title", &b.title, NAME_LIMIT)?,
        EntryBody::Identity(b) => check_len("title", &b.title, NAME_LIMIT)?,
        EntryBody::Passkey(b) => check_len("rp_id", &b.rp_id, NAME_LIMIT)?,
        EntryBody::Secret(b) => {
            check_len("title", &b.title, NAME_LIMIT)?;
            let mut seen = HashSet::new();
            for f in &b.fields {
                if f.name.is_empty() {
                    return Err(Error::Schema("secret field name is empty".into()));
                }
                check_len("secret field name", &f.name, FIELD_NAME_LIMIT)?;
                if !seen.insert(f.name.as_str()) {
                    return Err(Error::Schema("duplicate secret field name".into()));
                }
            }
        }
    }
    Ok(())
}

fn no_folder(e: &Entry, what: &str) -> Result<()> {
    if e.folder.is_some() {
        return Err(Error::Schema(format!("{what} cannot be in a folder")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ciborium::Value;

    use crate::codec::{encode_value, from_canonical, to_canonical};
    use crate::model::*;
    use crate::schema::*;
    use crate::{EntryId, Error, PeerId};

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn login_titled(t: &str) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: t.into(),
            username: "u".into(),
            password: "p".into(),
            urls: vec!["https://example.com".into()],
            totp_secret: None,
            notes: String::new(),
        }))
    }

    fn secret_with_names(names: &[&str]) -> Entry {
        Entry::new(EntryBody::Secret(Secret {
            title: "s".into(),
            fields: names
                .iter()
                .map(|n| SecretField {
                    name: (*n).into(),
                    value: SecretValue::Text("v".into()),
                    concealed: true,
                })
                .collect(),
            notes: String::new(),
            confirm_on_use: false,
        }))
    }

    fn secret_with_field_name(n: &str) -> Entry {
        secret_with_names(&[n])
    }

    fn folder_named(n: &str) -> Entry {
        Entry::new(EntryBody::Folder(Folder { name: n.into() }))
    }

    fn vault_meta_named(n: &str) -> Entry {
        let mut e = Entry::new(EntryBody::VaultMeta(VaultMeta {
            name: n.into(),
            created_by: PeerId([7; 32]),
            created_at: 5,
        }));
        e.entry_id = EntryId::VAULT_META;
        e
    }

    fn one_of_each_kind() -> Vec<Entry> {
        vec![
            vault_meta_named("Personal"),
            folder_named("Work"),
            login_titled("Mail"),
            Entry::new(EntryBody::SshKey(SshKey {
                title: "git".into(),
                private_key_pem: "-----BEGIN-----".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                comment: "me@host".into(),
                confirm_on_use: true,
            })),
            Entry::new(EntryBody::Card(Card {
                title: "Visa".into(),
                holder: "A B".into(),
                number: "4111111111111111".into(),
                expiry: "12/30".into(),
                cvv: "123".into(),
                notes: "n".into(),
            })),
            Entry::new(EntryBody::Identity(Identity {
                title: "Me".into(),
                first_name: "A".into(),
                middle_name: "B".into(),
                last_name: "C".into(),
                company: "D".into(),
                address_line1: "1 Road".into(),
                address_line2: String::new(),
                city: "Oslo".into(),
                region: "Oslo".into(),
                postal_code: "0150".into(),
                country: "NO".into(),
                phone: "+47".into(),
                email: "a@b.c".into(),
                notes: String::new(),
            })),
            Entry::new(EntryBody::Passkey(Passkey {
                rp_id: "example.com".into(),
                rp_name: "Example".into(),
                user_handle: vec![1, 2, 3],
                user_name: "alice".into(),
                credential_id: vec![9; 16],
                private_key: vec![0xa5; 40],
                created_at: 99,
            })),
            Entry::new(EntryBody::Secret(Secret {
                title: "keys".into(),
                fields: vec![
                    SecretField {
                        name: "age".into(),
                        value: SecretValue::Text("AGE-SECRET-KEY-1".into()),
                        concealed: true,
                    },
                    SecretField {
                        name: "p12".into(),
                        value: SecretValue::Bytes(vec![0, 255, 1]),
                        concealed: false,
                    },
                ],
                notes: "note".into(),
                confirm_on_use: true,
            })),
        ]
    }

    /// Edits the decoded CBOR tree of an encoded entry, then re-encodes it canonically.
    fn tamper(bytes: &[u8], f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
        let mut v: Value = from_canonical(bytes).unwrap();
        f(map_mut(&mut v));
        encode_value(&v).to_vec()
    }

    fn map_mut(v: &mut Value) -> &mut Vec<(Value, Value)> {
        match v {
            Value::Map(m) => m,
            _ => panic!("not a map"),
        }
    }

    fn get_mut<'a>(m: &'a mut [(Value, Value)], key: &str) -> &'a mut Value {
        &mut m.iter_mut().find(|(k, _)| *k == text(key)).unwrap().1
    }

    fn is_schema_err<T>(r: crate::Result<T>) -> bool {
        matches!(r, Err(Error::Schema(_)))
    }

    #[test]
    fn secret_duplicate_field_name_rejected() {
        assert!(is_schema_err(validate(&secret_with_names(&["key", "key"]))));
        assert!(validate(&secret_with_names(&["key", "key2"])).is_ok());
    }

    #[test]
    fn secret_empty_field_name_rejected() {
        assert!(is_schema_err(validate(&secret_with_field_name(""))));
    }

    #[test]
    fn secret_with_only_notes_is_valid() {
        let e = Entry::new(EntryBody::Secret(Secret {
            title: "note".into(),
            fields: vec![],
            notes: "text".into(),
            confirm_on_use: false,
        }));
        assert!(validate(&e).is_ok());
        assert_eq!(decode_plaintext(&encode_plaintext(&e).unwrap()).unwrap(), e);
    }

    #[test]
    fn secret_missing_confirm_on_use_is_schema_error() {
        let e = secret_with_names(&["a"]);
        let bytes = tamper(&encode_plaintext(&e).unwrap(), |top| {
            let entry = map_mut(get_mut(top, "entry"));
            let fields = map_mut(get_mut(entry, "fields"));
            fields.retain(|(k, _)| *k != text("confirm_on_use"));
        });
        assert!(is_schema_err(decode_plaintext(&bytes)));
    }

    #[test]
    fn missing_optional_fields_are_schema_errors() {
        // totp_secret is Option but still required (SQ7: no defaults).
        let bytes = tamper(&encode_plaintext(&login_titled("x")).unwrap(), |top| {
            let entry = map_mut(get_mut(top, "entry"));
            map_mut(get_mut(entry, "fields")).retain(|(k, _)| *k != text("totp_secret"));
        });
        assert!(is_schema_err(decode_plaintext(&bytes)));
        // folder is required at entry level.
        let bytes = tamper(&encode_plaintext(&login_titled("x")).unwrap(), |top| {
            map_mut(get_mut(top, "entry")).retain(|(k, _)| *k != text("folder"));
        });
        assert!(is_schema_err(decode_plaintext(&bytes)));
    }

    #[test]
    fn secret_value_tag_must_be_text_or_bytes() {
        let e = secret_with_names(&["a"]);
        let bytes = tamper(&encode_plaintext(&e).unwrap(), |top| {
            let entry = map_mut(get_mut(top, "entry"));
            let fields = map_mut(get_mut(entry, "fields"));
            let Value::Array(fs) = get_mut(fields, "fields") else {
                panic!()
            };
            let f0 = map_mut(&mut fs[0]);
            *get_mut(f0, "value") = Value::Map(vec![(text("Blob"), Value::Bytes(vec![1]))]);
        });
        assert!(is_schema_err(decode_plaintext(&bytes)));
    }

    #[test]
    fn bytes_value_is_cbor_byte_string() {
        let enc = to_canonical(&SecretValue::Bytes(vec![1, 2, 3])).unwrap();
        // map(1), text(5) "Bytes", then major type 2 (0x40..0x5f).
        assert_eq!(enc[0], 0xa1);
        assert_eq!(&enc[1..7], b"\x65Bytes");
        assert_eq!(enc[7] >> 5, 2);
        assert_eq!(&enc[8..], &[1, 2, 3]);
        let v: Value = from_canonical(&enc).unwrap();
        assert_eq!(
            v,
            Value::Map(vec![(text("Bytes"), Value::Bytes(vec![1, 2, 3]))])
        );
        // An array of integers is not a byte string.
        let arr = encode_value(&Value::Map(vec![(
            text("Bytes"),
            Value::Array(vec![Value::Integer(1.into())]),
        )]));
        assert!(from_canonical::<SecretValue>(&arr).is_err());
    }

    #[test]
    fn folder_or_vault_meta_with_folder_set_rejected() {
        let mut f = folder_named("a");
        f.folder = Some(EntryId([1; 16]));
        assert!(is_schema_err(validate(&f)));
        let mut m = vault_meta_named("a");
        m.folder = Some(EntryId([1; 16]));
        assert!(is_schema_err(validate(&m)));
        assert!(is_schema_err(decode_plaintext(
            &encode_plaintext(&f).unwrap()
        )));
    }

    #[test]
    fn vault_meta_id_and_kind_go_together() {
        let meta = vault_meta_named("v");
        assert_eq!(meta.entry_id, EntryId::VAULT_META);
        validate(&meta).unwrap();
        // A VaultMeta body under any other id.
        let mut moved = vault_meta_named("v");
        moved.entry_id = EntryId([1; 16]);
        assert!(is_schema_err(validate(&moved)));
        // Any other kind under the vault metadata id, also after a decode.
        for mut other in [login_titled("x"), folder_named("f")] {
            other.entry_id = EntryId::VAULT_META;
            assert!(is_schema_err(validate(&other)));
            assert!(is_schema_err(decode_plaintext(
                &encode_plaintext(&other).unwrap()
            )));
        }
    }

    #[test]
    fn login_with_folder_pointing_nowhere_is_valid() {
        let mut e = login_titled("x");
        e.folder = Some(EntryId([0xee; 16]));
        assert!(validate(&e).is_ok());
        assert_eq!(decode_plaintext(&encode_plaintext(&e).unwrap()).unwrap(), e);
    }

    #[test]
    fn unknown_field_rejected_for_every_kind() {
        for e in one_of_each_kind() {
            let good = encode_plaintext(&e).unwrap();
            assert!(decode_plaintext(&good).is_ok(), "{:?}", e.kind());
            let in_fields = tamper(&good, |top| {
                let entry = map_mut(get_mut(top, "entry"));
                map_mut(get_mut(entry, "fields")).push((text("extra"), Value::Bool(true)));
            });
            assert!(
                is_schema_err(decode_plaintext(&in_fields)),
                "{:?}",
                e.kind()
            );
            let in_entry = tamper(&good, |top| {
                map_mut(get_mut(top, "entry")).push((text("extra"), Value::Bool(true)));
            });
            assert!(is_schema_err(decode_plaintext(&in_entry)), "{:?}", e.kind());
            let in_top = tamper(&good, |top| top.push((text("extra"), Value::Bool(true))));
            assert!(is_schema_err(decode_plaintext(&in_top)), "{:?}", e.kind());
        }
    }

    #[test]
    fn unknown_field_rejected_in_secret_field() {
        let bytes = tamper(
            &encode_plaintext(&secret_with_names(&["a"])).unwrap(),
            |top| {
                let entry = map_mut(get_mut(top, "entry"));
                let fields = map_mut(get_mut(entry, "fields"));
                let Value::Array(fs) = get_mut(fields, "fields") else {
                    panic!()
                };
                map_mut(&mut fs[0]).push((text("extra"), Value::Bool(true)));
            },
        );
        assert!(is_schema_err(decode_plaintext(&bytes)));
    }

    #[test]
    fn format_and_kind_are_checked() {
        let good = encode_plaintext(&login_titled("x")).unwrap();
        let bad_format = tamper(&good, |top| {
            *get_mut(top, "format") = Value::Integer(2.into())
        });
        assert!(is_schema_err(decode_plaintext(&bad_format)));
        let bad_kind = tamper(&good, |top| {
            *get_mut(top, "kind") = Value::Integer(8.into())
        });
        assert!(is_schema_err(decode_plaintext(&bad_kind)));
        // Kind that does not match the fields.
        let wrong_kind = tamper(&good, |top| {
            *get_mut(top, "kind") = Value::Integer(4.into())
        });
        assert!(is_schema_err(decode_plaintext(&wrong_kind)));
        assert!(is_schema_err(decode_plaintext(&[])));
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert!(is_schema_err(decode_plaintext(&trailing)));
    }

    #[test]
    fn wrong_length_ids_rejected() {
        let good = encode_plaintext(&login_titled("x")).unwrap();
        let bytes = tamper(&good, |top| {
            *get_mut(map_mut(get_mut(top, "entry")), "entry_id") = Value::Bytes(vec![0; 15]);
        });
        assert!(is_schema_err(decode_plaintext(&bytes)));
    }

    #[test]
    fn kind_numbers_are_fixed() {
        let expect = [0u8, 1, 2, 3, 4, 5, 6, 7];
        for (e, n) in one_of_each_kind().iter().zip(expect) {
            let v: Value = from_canonical(&encode_plaintext(e).unwrap()).unwrap();
            let Value::Map(m) = v else { panic!() };
            let (_, k) = m.iter().find(|(k, _)| *k == text("kind")).unwrap();
            assert_eq!(*k, Value::Integer(n.into()));
            assert_eq!(e.kind().as_u8(), n);
            assert_eq!(Kind::from_u8(n).unwrap(), e.kind());
        }
        assert!(Kind::from_u8(8).is_none());
    }

    #[test]
    fn name_limits_count_utf8_bytes() {
        let ok = "ж".repeat(170) + "ab"; // 342 bytes
        let bad = "ж".repeat(256) + "a"; // 513 bytes
        assert!(validate(&login_titled(&ok)).is_ok());
        assert!(validate(&login_titled(&bad)).is_err());
        assert!(validate(&login_titled(&"a".repeat(512))).is_ok());
        assert!(validate(&secret_with_field_name(&"a".repeat(128))).is_ok());
        assert!(validate(&secret_with_field_name(&"a".repeat(129))).is_err());
        assert!(validate(&secret_with_field_name(&"ж".repeat(65))).is_err()); // 130 bytes
        assert!(validate(&folder_named(&"a".repeat(512))).is_ok());
        assert!(validate(&folder_named(&"a".repeat(513))).is_err());
        assert!(validate(&vault_meta_named(&"a".repeat(512))).is_ok());
        assert!(validate(&vault_meta_named(&"a".repeat(513))).is_err());
        assert!(is_schema_err(decode_plaintext(
            &encode_plaintext(&login_titled(&bad)).unwrap()
        )));
    }

    #[test]
    fn passkey_rp_id_limit_is_512_bytes_but_other_names_are_free() {
        let passkey = |rp_id: &str, rp_name: &str, user_name: &str| {
            Entry::new(EntryBody::Passkey(Passkey {
                rp_id: rp_id.into(),
                rp_name: rp_name.into(),
                user_handle: vec![1],
                user_name: user_name.into(),
                credential_id: vec![2],
                private_key: vec![3],
                created_at: 1,
            }))
        };
        assert!(validate(&passkey(&"a".repeat(512), "n", "u")).is_ok());
        assert!(is_schema_err(validate(&passkey(
            &"a".repeat(513),
            "n",
            "u"
        ))));
        assert!(is_schema_err(validate(&passkey(
            &"ж".repeat(257),
            "n",
            "u"
        )))); // 514 bytes
        assert!(validate(&passkey("a.b", &"n".repeat(600), &"u".repeat(600))).is_ok());
    }

    /// Runs `edit` on the fields map of a valid entry and returns the decode error text.
    fn decode_error_after(e: &Entry, edit: impl FnOnce(&mut Vec<(Value, Value)>)) -> String {
        let bytes = tamper(&encode_plaintext(e).unwrap(), |top| {
            edit(map_mut(get_mut(map_mut(get_mut(top, "entry")), "fields")));
        });
        match decode_plaintext(&bytes) {
            Err(Error::Schema(m)) => m,
            other => panic!("expected schema error, got {other:?}"),
        }
    }

    #[test]
    fn decode_errors_do_not_quote_values() {
        let canary = "CANARY-SECRET-42";
        // Integer where the password string should be.
        let m = decode_error_after(&login_titled("x"), |f| {
            *get_mut(f, "password") = Value::Integer(424_242.into());
        });
        assert!(
            !m.contains("424242") && !m.contains("424_242") && !m.contains(canary),
            "{m}"
        );
        assert!(m.contains("Login"), "{m}");
        // String where a bool is expected.
        let ssh = Entry::new(EntryBody::SshKey(SshKey {
            title: "t".into(),
            private_key_pem: "k".into(),
            public_key: "p".into(),
            comment: String::new(),
            confirm_on_use: false,
        }));
        let m = decode_error_after(&ssh, |f| {
            *get_mut(f, "confirm_on_use") = text(canary);
        });
        assert!(!m.contains(canary), "{m}");
        // Canary as an unknown field name and as a wrong-typed field value.
        let m = decode_error_after(&login_titled("x"), |f| {
            f.push((text(canary), Value::Bool(true)))
        });
        assert!(!m.contains(canary), "{m}");
        let m = decode_error_after(&login_titled("x"), |f| {
            *get_mut(f, "urls") = text(canary);
        });
        assert!(!m.contains(canary), "{m}");
        // Canary outside `fields`, in the envelope.
        let bytes = tamper(&encode_plaintext(&login_titled("x")).unwrap(), |top| {
            *get_mut(map_mut(get_mut(top, "entry")), "deleted") = text(canary);
        });
        let Err(Error::Schema(m)) = decode_plaintext(&bytes) else {
            panic!()
        };
        assert!(!m.contains(canary), "{m}");
        let bytes = tamper(&encode_plaintext(&login_titled("x")).unwrap(), |top| {
            *get_mut(top, "format") = text(canary);
        });
        let Err(Error::Schema(m)) = decode_plaintext(&bytes) else {
            panic!()
        };
        assert!(!m.contains(canary), "{m}");
    }

    #[test]
    fn plaintext_roundtrip_all_kinds() {
        for e in one_of_each_kind() {
            let enc = encode_plaintext(&e).unwrap();
            assert_eq!(decode_plaintext(&enc).unwrap(), e, "{:?}", e.kind());
            // Deterministic.
            assert_eq!(*encode_plaintext(&e).unwrap(), *enc);
        }
    }

    #[test]
    fn entry_new_defaults() {
        let e = login_titled("t");
        assert_eq!(e.folder, None);
        assert_eq!((e.created_at, e.updated_at, e.deleted), (0, 0, false));
        assert_ne!(e.entry_id, login_titled("t").entry_id);
        assert_eq!(e.kind(), Kind::Login);
    }

    #[test]
    fn title_per_kind() {
        let titles: Vec<String> = one_of_each_kind()
            .iter()
            .map(|e| e.body.title().to_string())
            .collect();
        assert_eq!(
            titles,
            [
                "Personal",
                "Work",
                "Mail",
                "git",
                "Visa",
                "Me",
                "example.com",
                "keys"
            ]
        );
    }

    #[test]
    fn debug_does_not_leak_secrets() {
        for mut e in one_of_each_kind() {
            e.entry_id = EntryId([0; 16]); // random id bytes could contain a needle
            let d = format!("{e:?}");
            for leak in [
                "p\"",
                "4111",
                "123",
                "BEGIN",
                "AGE-SECRET",
                "note",
                "Oslo",
                "a@b.c",
                "0xa5",
                "165",
            ] {
                assert!(!d.contains(leak), "{:?} leaks {leak}: {d}", e.kind());
            }
        }
    }
}
