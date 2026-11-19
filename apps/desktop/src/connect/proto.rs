//! The messages of `ext.sock` (design 2026-11-19 §5): JSON objects with a `"type"` tag, one per
//! frame (`core_api::read_frame`). Ids and tokens are lower-case hex strings. A password is a
//! [`HexSecret`] (the hex of its UTF-8 bytes), never a JSON string. A request with an unknown
//! field or an unknown type does not parse, and the server closes the connection.
//!
//! Every answer has the `request_id` of its request, except a `ProtocolError` for a frame that
//! did not parse (its request id is not known). Pushes have no `request_id`. The `Debug` output of
//! these types shows the type and the ids only: no token, password, username, title or origin.

use std::fmt;
use std::io;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

use crate::core_api::{CheckStatus, ClientId, ClientToken, EntryId, HexSecret, LoginItem, VaultId};

/// A client token on the wire: 64 lower-case hex characters. As for a [`HexSecret`], only a
/// string without a JSON escape parses, so serde_json borrows it from the zeroized frame and
/// never copies it into its own scratch buffer. Never shown in `Debug`.
pub struct Token(pub ClientToken);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Serialize for Token {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_hex())
    }
}

impl<'de> Deserialize<'de> for Token {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Token, D::Error> {
        /// Takes only a string that borrows from the input: one with no escape.
        struct Borrowed;

        impl<'de> Visitor<'de> for Borrowed {
            type Value = Token;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("64 lower-case hex characters without escapes")
            }

            // The error texts never quote the token.
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Token, E> {
                ClientToken::from_hex(v)
                    .map(Token)
                    .ok_or_else(|| E::custom("a token that is not 64 lower-case hex characters"))
            }

            fn visit_str<E: de::Error>(self, _: &str) -> Result<Token, E> {
                Err(E::custom("a token with a JSON escape"))
            }

            fn visit_string<E: de::Error>(self, mut v: String) -> Result<Token, E> {
                v.zeroize();
                Err(E::custom("a token with a JSON escape"))
            }
        }

        deserializer.deserialize_str(Borrowed)
    }
}

/// An id with a lower-case hex form on the wire.
trait HexId: Sized {
    fn hex(&self) -> String;
    fn parse_hex(s: &str) -> Option<Self>;
}

impl HexId for VaultId {
    fn hex(&self) -> String {
        self.to_hex()
    }

    fn parse_hex(s: &str) -> Option<VaultId> {
        VaultId::from_hex(s).ok()
    }
}

impl HexId for EntryId {
    fn hex(&self) -> String {
        self.to_hex()
    }

    fn parse_hex(s: &str) -> Option<EntryId> {
        EntryId::from_hex(s).ok()
    }
}

impl HexId for ClientId {
    fn hex(&self) -> String {
        self.to_hex()
    }

    fn parse_hex(s: &str) -> Option<ClientId> {
        ClientId::from_hex(s)
    }
}

/// `#[serde(with = "hex_id")]`: an id as its lower-case hex string.
mod hex_id {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::HexId;

    pub(super) fn serialize<T: HexId, S: Serializer>(id: &T, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&id.hex())
    }

    pub(super) fn deserialize<'de, T: HexId, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
        let text = String::deserialize(d)?;
        T::parse_hex(&text).ok_or_else(|| de::Error::custom("an id that is not lower-case hex"))
    }
}

fn zeroizing_str<S: Serializer>(text: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(text)
}

/// The `kind` of a `Pair`. This socket pairs browsers only, so any other kind does not parse.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairKind {
    Browser,
}

/// A message of the extension (design §5). Every request but `Pair` and `Cancel` carries the
/// token; for `ShowApp` it is optional (missing or `null`). `current_password` may be missing
/// or `null`.
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Request {
    Pair {
        request_id: u64,
        kind: PairKind,
        label: String,
    },
    Status {
        request_id: u64,
        token: Token,
    },
    ListMatching {
        request_id: u64,
        token: Token,
        origin: String,
    },
    GetCredential {
        request_id: u64,
        token: Token,
        #[serde(with = "hex_id")]
        vault_id: VaultId,
        #[serde(with = "hex_id")]
        entry_id: EntryId,
        origin: String,
    },
    PopupSearch {
        request_id: u64,
        token: Token,
        query: String,
    },
    CheckLogin {
        request_id: u64,
        token: Token,
        origin: String,
        username: String,
        password: HexSecret,
        current_password: Option<HexSecret>,
    },
    SaveCredential {
        request_id: u64,
        token: Token,
        origin: String,
        #[serde(with = "hex_id")]
        vault_id: VaultId,
        username: String,
        password: HexSecret,
    },
    UpdatePassword {
        request_id: u64,
        token: Token,
        #[serde(with = "hex_id")]
        vault_id: VaultId,
        #[serde(with = "hex_id")]
        entry_id: EntryId,
        origin: String,
        username: String,
        password: HexSecret,
    },
    OpenEntry {
        request_id: u64,
        token: Token,
        #[serde(with = "hex_id")]
        vault_id: VaultId,
        #[serde(with = "hex_id")]
        entry_id: EntryId,
    },
    ShowApp {
        request_id: u64,
        token: Option<Token>,
    },
    Cancel {
        request_id: u64,
        target_request_id: u64,
    },
}

impl Request {
    pub fn request_id(&self) -> u64 {
        match self {
            Request::Pair { request_id, .. }
            | Request::Status { request_id, .. }
            | Request::ListMatching { request_id, .. }
            | Request::GetCredential { request_id, .. }
            | Request::PopupSearch { request_id, .. }
            | Request::CheckLogin { request_id, .. }
            | Request::SaveCredential { request_id, .. }
            | Request::UpdatePassword { request_id, .. }
            | Request::OpenEntry { request_id, .. }
            | Request::ShowApp { request_id, .. }
            | Request::Cancel { request_id, .. } => *request_id,
        }
    }

    /// The `"type"` tag.
    pub fn name(&self) -> &'static str {
        match self {
            Request::Pair { .. } => "Pair",
            Request::Status { .. } => "Status",
            Request::ListMatching { .. } => "ListMatching",
            Request::GetCredential { .. } => "GetCredential",
            Request::PopupSearch { .. } => "PopupSearch",
            Request::CheckLogin { .. } => "CheckLogin",
            Request::SaveCredential { .. } => "SaveCredential",
            Request::UpdatePassword { .. } => "UpdatePassword",
            Request::OpenEntry { .. } => "OpenEntry",
            Request::ShowApp { .. } => "ShowApp",
            Request::Cancel { .. } => "Cancel",
        }
    }
}

/// The type and the request id only.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(self.name())
            .field("request_id", &self.request_id())
            .finish_non_exhaustive()
    }
}

/// One vault of a `Status` answer.
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct VaultRow {
    #[serde(with = "hex_id")]
    pub vault_id: VaultId,
    pub name: String,
}

/// One Login of `Matches`, `SearchResults` and `LoginCheck`: names only, never a password or a
/// URL. `secure` (false for an `http:` origin) is on the items of one origin (`Matches`,
/// `LoginCheck`); without it (`SearchResults`) the key is left out.
#[derive(Serialize, Clone, PartialEq, Eq)]
pub struct Item {
    #[serde(with = "hex_id")]
    pub vault_id: VaultId,
    pub vault_name: String,
    #[serde(with = "hex_id")]
    pub entry_id: EntryId,
    pub title: String,
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
}

impl Item {
    pub fn new(item: LoginItem, secure: Option<bool>) -> Item {
        Item {
            vault_id: item.vault,
            vault_name: item.vault_name,
            entry_id: item.entry,
            title: item.title,
            username: item.username,
            secure,
        }
    }
}

/// Shows the ids only: no title and no username.
impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("vault_id", &self.vault_id)
            .field("entry_id", &self.entry_id)
            .finish_non_exhaustive()
    }
}

/// The `status` of a `LoginCheck` (design §7.4 step 3).
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoginStatus {
    Known,
    New,
    Changed,
}

impl From<CheckStatus> for LoginStatus {
    fn from(status: CheckStatus) -> LoginStatus {
        match status {
            CheckStatus::Known => LoginStatus::Known,
            CheckStatus::New => LoginStatus::New,
            CheckStatus::Changed => LoginStatus::Changed,
        }
    }
}

/// The desktop's answer to one request (design §5).
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Answer {
    Paired {
        request_id: u64,
        #[serde(with = "hex_id")]
        client_id: ClientId,
        token: Token,
    },
    Denied {
        request_id: u64,
    },
    Busy {
        request_id: u64,
    },
    Locked {
        request_id: u64,
    },
    Unpaired {
        request_id: u64,
    },
    /// Then the connection closes. No `request_id` for a frame that did not parse.
    ProtocolError {
        #[serde(skip_serializing_if = "Option::is_none")]
        request_id: Option<u64>,
    },
    Status {
        request_id: u64,
        locked: bool,
        vaults: Vec<VaultRow>,
    },
    Matches {
        request_id: u64,
        items: Vec<Item>,
    },
    Credential {
        request_id: u64,
        #[serde(serialize_with = "zeroizing_str")]
        username: Zeroizing<String>,
        password: HexSecret,
    },
    SearchResults {
        request_id: u64,
        items: Vec<Item>,
        truncated: bool,
    },
    LoginCheck {
        request_id: u64,
        status: LoginStatus,
        items: Vec<Item>,
    },
    Saved {
        request_id: u64,
        #[serde(with = "hex_id")]
        entry_id: EntryId,
    },
    Updated {
        request_id: u64,
    },
    Refused {
        request_id: u64,
    },
    NotFound {
        request_id: u64,
    },
    Changed {
        request_id: u64,
    },
    Done {
        request_id: u64,
    },
}

impl Answer {
    /// The request this answers; `None` for a `ProtocolError` of a frame that did not parse.
    pub fn request_id(&self) -> Option<u64> {
        match self {
            Answer::ProtocolError { request_id } => *request_id,
            Answer::Paired { request_id, .. }
            | Answer::Denied { request_id }
            | Answer::Busy { request_id }
            | Answer::Locked { request_id }
            | Answer::Unpaired { request_id }
            | Answer::Status { request_id, .. }
            | Answer::Matches { request_id, .. }
            | Answer::Credential { request_id, .. }
            | Answer::SearchResults { request_id, .. }
            | Answer::LoginCheck { request_id, .. }
            | Answer::Saved { request_id, .. }
            | Answer::Updated { request_id }
            | Answer::Refused { request_id }
            | Answer::NotFound { request_id }
            | Answer::Changed { request_id }
            | Answer::Done { request_id } => Some(*request_id),
        }
    }

    /// The `"type"` tag.
    pub fn name(&self) -> &'static str {
        match self {
            Answer::Paired { .. } => "Paired",
            Answer::Denied { .. } => "Denied",
            Answer::Busy { .. } => "Busy",
            Answer::Locked { .. } => "Locked",
            Answer::Unpaired { .. } => "Unpaired",
            Answer::ProtocolError { .. } => "ProtocolError",
            Answer::Status { .. } => "Status",
            Answer::Matches { .. } => "Matches",
            Answer::Credential { .. } => "Credential",
            Answer::SearchResults { .. } => "SearchResults",
            Answer::LoginCheck { .. } => "LoginCheck",
            Answer::Saved { .. } => "Saved",
            Answer::Updated { .. } => "Updated",
            Answer::Refused { .. } => "Refused",
            Answer::NotFound { .. } => "NotFound",
            Answer::Changed { .. } => "Changed",
            Answer::Done { .. } => "Done",
        }
    }
}

/// The type and the request id only.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(self.name())
            .field("request_id", &self.request_id())
            .finish_non_exhaustive()
    }
}

/// A message of the desktop that answers no request (design §4.2, §5).
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(tag = "type")]
pub enum Push {
    Locked,
    Unlocked,
    AclChanged,
    Unpaired,
}

/// The request in `frame`; `None` for a frame that is not one (not a JSON object, an unknown
/// type or field, a bad id or token, a secret with a JSON escape). The frame is never copied
/// into a `serde_json::Value`, and the error, which can quote the frame, is dropped.
///
/// A message is a JSON object (design §5). Serde would also take an array with the tag first
/// (`["ShowApp",1,null]`) for an internally tagged enum, so the first byte after JSON white
/// space must be `{`.
pub fn decode(frame: &[u8]) -> Option<Request> {
    let first = frame
        .iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
    if first != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(frame).ok()
}

/// The JSON of `msg` in a zeroizing buffer. The size is counted first, so the buffer never
/// grows (a reallocation would leave an unzeroized copy of a secret behind).
pub fn encode<T: Serialize>(msg: &T) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(encoded_len(msg)?));
    serde_json::to_writer(&mut *buf, msg)?;
    Ok(buf)
}

/// The length in bytes of the JSON that [`encode`] makes of `msg`; nothing is kept.
pub fn encoded_len<T: Serialize>(msg: &T) -> serde_json::Result<usize> {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, msg)?;
    Ok(count.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn token_hex() -> String {
        "ab".repeat(32)
    }

    /// The lower-case hex of the UTF-8 bytes of `text`.
    fn hex(text: &str) -> String {
        text.bytes().map(|b| format!("{b:02x}")).collect()
    }

    fn vault() -> VaultId {
        VaultId([0x1a; 32])
    }

    fn entry() -> EntryId {
        EntryId([0x22; 16])
    }

    fn json_of<T: Serialize>(msg: &T) -> Value {
        serde_json::from_slice(&encode(msg).unwrap()).unwrap()
    }

    /// One request of each type, as the extension sends it, and its tag.
    fn every_request() -> Vec<(Value, &'static str)> {
        let t = token_hex();
        let (v, e) = (vault().to_hex(), entry().to_hex());
        let o = "https://example.com";
        vec![
            (
                json!({"type": "Pair", "request_id": 1, "kind": "Browser", "label": "Chrome"}),
                "Pair",
            ),
            (
                json!({"type": "Status", "request_id": 2, "token": t}),
                "Status",
            ),
            (
                json!({"type": "ListMatching", "request_id": 3, "token": t, "origin": o}),
                "ListMatching",
            ),
            (
                json!({"type": "GetCredential", "request_id": 4, "token": t, "vault_id": v,
                    "entry_id": e, "origin": o}),
                "GetCredential",
            ),
            (
                json!({"type": "PopupSearch", "request_id": 5, "token": t, "query": "exa"}),
                "PopupSearch",
            ),
            (
                json!({"type": "CheckLogin", "request_id": 6, "token": t, "origin": o,
                    "username": "me", "password": "7077", "current_password": null}),
                "CheckLogin",
            ),
            (
                json!({"type": "SaveCredential", "request_id": 7, "token": t, "origin": o,
                    "vault_id": v, "username": "me", "password": "7077"}),
                "SaveCredential",
            ),
            (
                json!({"type": "UpdatePassword", "request_id": 8, "token": t, "vault_id": v,
                    "entry_id": e, "origin": o, "username": "me", "password": "7077"}),
                "UpdatePassword",
            ),
            (
                json!({"type": "OpenEntry", "request_id": 9, "token": t, "vault_id": v,
                    "entry_id": e}),
                "OpenEntry",
            ),
            (
                json!({"type": "ShowApp", "request_id": 10, "token": t}),
                "ShowApp",
            ),
            (
                json!({"type": "Cancel", "request_id": 11, "target_request_id": 3}),
                "Cancel",
            ),
        ]
    }

    fn parse(v: &Value) -> Option<Request> {
        decode(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn every_request_type_parses() {
        for (i, (msg, name)) in every_request().into_iter().enumerate() {
            let req = parse(&msg).unwrap_or_else(|| panic!("{msg}"));
            assert_eq!(req.name(), name);
            assert_eq!(req.request_id(), i as u64 + 1);
        }
        let req = parse(&every_request()[3].0).unwrap();
        let Request::GetCredential {
            vault_id,
            entry_id,
            origin,
            ..
        } = req
        else {
            panic!("not a GetCredential");
        };
        assert_eq!((vault_id, entry_id), (vault(), entry()));
        assert_eq!(origin, "https://example.com");
        let Some(Request::CheckLogin {
            password,
            current_password: None,
            ..
        }) = parse(&every_request()[5].0)
        else {
            panic!("not a CheckLogin without a current password");
        };
        assert_eq!(password.decode().unwrap().as_str(), "pw");
    }

    #[test]
    fn optional_fields_may_be_missing_or_null() {
        let show = parse(&json!({"type": "ShowApp", "request_id": 1})).unwrap();
        assert!(matches!(show, Request::ShowApp { token: None, .. }));
        let show = parse(&json!({"type": "ShowApp", "request_id": 1, "token": null})).unwrap();
        assert!(matches!(show, Request::ShowApp { token: None, .. }));
        let check = parse(
            &json!({"type": "CheckLogin", "request_id": 1, "token": token_hex(),
            "origin": "https://a.example", "username": "", "password": "61",
            "current_password": "62"}),
        )
        .unwrap();
        let Request::CheckLogin {
            current_password: Some(current),
            ..
        } = check
        else {
            panic!("not a CheckLogin with a current password");
        };
        assert_eq!(current.decode().unwrap().as_str(), "b");
    }

    #[test]
    fn unknown_fields_types_and_bad_values_do_not_parse() {
        for (mut msg, _) in every_request() {
            msg["extra"] = json!(1);
            assert!(parse(&msg).is_none(), "{msg}");
        }
        for (mut msg, _) in every_request() {
            msg.as_object_mut().unwrap().remove("request_id");
            assert!(parse(&msg).is_none(), "{msg}");
        }
        let t = token_hex();
        for msg in [
            json!({"type": "Nope", "request_id": 1}),
            json!({"type": "status", "request_id": 1, "token": t}),
            json!({"type": "Status", "request_id": -1, "token": t}),
            json!({"type": "Status", "request_id": 1.5, "token": t}),
            json!({"type": "Status", "request_id": 1}),
            json!({"type": "Status", "request_id": 1, "token": t.to_uppercase()}),
            json!({"type": "Status", "request_id": 1, "token": &t[..62]}),
            json!({"type": "Status", "request_id": 1, "token": format!("{t}ab")}),
            json!({"type": "Pair", "request_id": 1, "kind": "Cli", "label": "x"}),
            json!({"type": "Pair", "request_id": 1, "label": "x"}),
            json!({"type": "OpenEntry", "request_id": 1, "token": t,
                "vault_id": vault().to_hex().to_uppercase(), "entry_id": entry().to_hex()}),
            json!({"type": "OpenEntry", "request_id": 1, "token": t,
                "vault_id": entry().to_hex(), "entry_id": entry().to_hex()}),
            json!({"type": "SaveCredential", "request_id": 1, "token": t, "origin": "o",
                "vault_id": vault().to_hex(), "username": "me", "password": 7}),
            json!([]),
            // Serde would take an array with the tag first for an internally tagged enum, but a
            // message is a JSON object (design §5).
            json!(["ShowApp", 1, null]),
            json!(["Cancel", 1, 2]),
            json!(["Status", 1, t]),
            json!("Status"),
        ] {
            assert!(parse(&msg).is_none(), "{msg}");
        }
        assert!(decode(b"").is_none());
        assert!(decode(br#" ["ShowApp",1,null]"#).is_none());
        // White space before the object is JSON and parses.
        assert!(decode(b" \n{\"type\":\"ShowApp\",\"request_id\":1}").is_some());
        assert!(decode(b"\xff").is_none());
        assert!(decode(br#"{"type":"ShowApp","request_id":1"#).is_none());
    }

    /// `61`, the hex of "a", with each digit written as a JSON escape (a backslash, `u` and four hex
    /// digits). After the unescape it is a valid password; the escape alone refuses it.
    const ESCAPED_61: &str = concat!('\\', "u0036", '\\', "u0031");

    // F3 (design §5): a token or a password with a JSON escape would pass through serde_json's
    // scratch buffer, so the frame is refused.
    #[test]
    fn a_secret_with_a_json_escape_does_not_parse() {
        let t = token_hex();
        let escaped_token = format!("{}u0061{}", '\\', &t[1..]);
        for body in [
            format!(r#"{{"type":"Status","request_id":1,"token":"{escaped_token}"}}"#),
            format!(
                r#"{{"type":"CheckLogin","request_id":1,"token":"{t}","origin":"o","username":"","password":"{ESCAPED_61}","current_password":null}}"#
            ),
            format!(
                r#"{{"type":"CheckLogin","request_id":1,"token":"{t}","origin":"o","username":"","password":"61","current_password":"{ESCAPED_61}"}}"#
            ),
        ] {
            assert!(decode(body.as_bytes()).is_none(), "{body}");
        }
        // The same frames without the escape parse.
        let plain = format!(r#"{{"type":"Status","request_id":1,"token":"{t}"}}"#);
        assert!(decode(plain.as_bytes()).is_some());
    }

    #[test]
    fn answers_and_pushes_serialize_exactly() {
        let item = |secure| Item {
            vault_id: vault(),
            vault_name: "Work".into(),
            entry_id: entry(),
            title: "Example".into(),
            username: "me".into(),
            secure,
        };
        let (v, e) = (vault().to_hex(), entry().to_hex());
        let item_json = json!({"vault_id": v, "vault_name": "Work", "entry_id": e,
            "title": "Example", "username": "me"});
        let mut secure_json = item_json.clone();
        secure_json["secure"] = json!(false);
        let token = ClientToken::from_hex(&token_hex()).unwrap();
        let cases: Vec<(Answer, Value)> = vec![
            (
                Answer::Paired {
                    request_id: 1,
                    client_id: ClientId([0x33; 16]),
                    token: Token(token),
                },
                json!({"type": "Paired", "request_id": 1, "client_id": "33".repeat(16),
                    "token": token_hex()}),
            ),
            (
                Answer::Denied { request_id: 1 },
                json!({"type": "Denied", "request_id": 1}),
            ),
            (
                Answer::Busy { request_id: 1 },
                json!({"type": "Busy", "request_id": 1}),
            ),
            (
                Answer::Locked { request_id: 1 },
                json!({"type": "Locked", "request_id": 1}),
            ),
            (
                Answer::Unpaired { request_id: 1 },
                json!({"type": "Unpaired", "request_id": 1}),
            ),
            (
                Answer::ProtocolError {
                    request_id: Some(1),
                },
                json!({"type": "ProtocolError", "request_id": 1}),
            ),
            (
                Answer::ProtocolError { request_id: None },
                json!({"type": "ProtocolError"}),
            ),
            (
                Answer::Status {
                    request_id: 1,
                    locked: false,
                    vaults: vec![VaultRow {
                        vault_id: vault(),
                        name: "Work".into(),
                    }],
                },
                json!({"type": "Status", "request_id": 1, "locked": false,
                    "vaults": [{"vault_id": v, "name": "Work"}]}),
            ),
            (
                Answer::Matches {
                    request_id: 1,
                    items: vec![item(Some(false))],
                },
                json!({"type": "Matches", "request_id": 1, "items": [secure_json]}),
            ),
            (
                Answer::Credential {
                    request_id: 1,
                    username: Zeroizing::new("me".into()),
                    password: HexSecret::encode("pw"),
                },
                json!({"type": "Credential", "request_id": 1, "username": "me",
                    "password": "7077"}),
            ),
            (
                Answer::SearchResults {
                    request_id: 1,
                    items: vec![item(None)],
                    truncated: true,
                },
                json!({"type": "SearchResults", "request_id": 1, "items": [item_json],
                    "truncated": true}),
            ),
            (
                Answer::LoginCheck {
                    request_id: 1,
                    status: CheckStatus::Changed.into(),
                    items: vec![item(Some(true))],
                },
                json!({"type": "LoginCheck", "request_id": 1, "status": "Changed",
                    "items": [{"vault_id": v, "vault_name": "Work", "entry_id": e,
                        "title": "Example", "username": "me", "secure": true}]}),
            ),
            (
                Answer::Saved {
                    request_id: 1,
                    entry_id: entry(),
                },
                json!({"type": "Saved", "request_id": 1, "entry_id": e}),
            ),
            (
                Answer::Updated { request_id: 1 },
                json!({"type": "Updated", "request_id": 1}),
            ),
            (
                Answer::Refused { request_id: 1 },
                json!({"type": "Refused", "request_id": 1}),
            ),
            (
                Answer::NotFound { request_id: 1 },
                json!({"type": "NotFound", "request_id": 1}),
            ),
            (
                Answer::Changed { request_id: 1 },
                json!({"type": "Changed", "request_id": 1}),
            ),
            (
                Answer::Done { request_id: 1 },
                json!({"type": "Done", "request_id": 1}),
            ),
        ];
        for (answer, expected) in &cases {
            assert_eq!(&json_of(answer), expected, "{answer:?}");
            assert_eq!(answer.name(), expected["type"]);
        }
        for (push, name) in [
            (Push::Locked, "Locked"),
            (Push::Unlocked, "Unlocked"),
            (Push::AclChanged, "AclChanged"),
            (Push::Unpaired, "Unpaired"),
        ] {
            assert_eq!(json_of(&push), json!({ "type": name }));
        }
        for (status, name) in [
            (CheckStatus::Known, "Known"),
            (CheckStatus::New, "New"),
            (CheckStatus::Changed, "Changed"),
        ] {
            assert_eq!(json_of(&LoginStatus::from(status)), json!(name));
        }
    }

    #[test]
    fn a_secret_goes_out_without_an_escape() {
        let odd = "a\"b\\c\nd é 😀";
        let body = encode(&Answer::Credential {
            request_id: 1,
            username: Zeroizing::new("me".into()),
            password: HexSecret::encode(odd),
        })
        .unwrap();
        assert!(!body.contains(&b'\\'), "{}", String::from_utf8_lossy(&body));
        let v: Value = serde_json::from_slice(&body).unwrap();
        let back = HexSecret::from_text(v["password"].as_str().unwrap());
        assert_eq!(back.decode().unwrap().as_str(), odd);
    }

    #[test]
    fn debug_shows_no_secret() {
        let t = token_hex();
        let check = parse(&json!({"type": "CheckLogin", "request_id": 4, "token": t,
            "origin": "https://secret-site.example", "username": "secret-user",
            "password": hex("hunter2"), "current_password": hex("old-pass")}))
        .unwrap();
        let credential = Answer::Credential {
            request_id: 5,
            username: Zeroizing::new("secret-user".into()),
            password: HexSecret::encode("hunter2"),
        };
        let paired = Answer::Paired {
            request_id: 6,
            client_id: ClientId([0x33; 16]),
            token: Token(ClientToken::from_hex(&t).unwrap()),
        };
        let item = Item {
            vault_id: vault(),
            vault_name: "secret-vault".into(),
            entry_id: entry(),
            title: "secret-title".into(),
            username: "secret-user".into(),
            secure: Some(true),
        };
        let texts = [
            format!("{check:?}"),
            format!("{credential:?}"),
            format!("{paired:?}"),
            format!("{item:?}"),
            format!("{:?}", Token(ClientToken::from_hex(&t).unwrap())),
        ];
        for text in &texts {
            for secret in [
                "hunter2",
                "old-pass",
                "secret",
                &hex("hunter2"),
                &hex("old-pass"),
                &t,
                &t[..8],
            ] {
                assert!(!text.contains(secret), "{text} shows {secret}");
            }
        }
        assert_eq!(texts[0], "CheckLogin { request_id: 4, .. }");
    }
}
