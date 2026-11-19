//! The messages of the control socket (design §4.4a): JSON objects with a `"type"` tag, one per
//! frame (`p2pass_core::ipc`). Ids are lower-case hex strings. The password and the invite code are
//! [`HexSecret`]s, and every encoded message goes into a zeroizing buffer.

use std::fmt;
use std::io;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroizing;

use p2pass_core::ipc::{HexSecret, read_frame, write_frame};

/// A client's message to the service. `CreateInvite.sync_wait`: the seconds the service waits
/// after the admit for the restore proof (`invite --sync-wait`).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum Request {
    Status,
    AllowRelay { vault: String, on: bool },
    Unlock { password: HexSecret },
    ListVaults,
    CreateInvite { vault: String, sync_wait: u64 },
    Confirm { request: u64, allow: bool },
    Join { code: HexSecret },
    RelayConsent { yes: bool },
}

/// The service's message to a client.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum Reply {
    Status(StatusReport),
    Done,
    Unlocked,
    Vaults {
        vaults: Vec<VaultLine>,
    },
    InviteCode {
        code: HexSecret,
        expires_at: u64,
    },
    JoinRequested {
        request: u64,
        device_name: String,
        sas: String,
        relayed: bool,
    },
    Admitted,
    Synced,
    NotSyncedYet {
        reason: String,
    },
    RelayConsentNeeded,
    Sas {
        sas: String,
    },
    Joined {
        vault: String,
    },
    Error {
        kind: ErrorKind,
        message: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorKind {
    WrongPassword,
    Busy,
    NotFound,
    Denied,
    Failed,
    Protocol,
}

/// The answer to `Status` (design §4.4 `status`). Times are wall ms since the UNIX epoch.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct StatusReport {
    pub device_id: String,
    pub device_name: String,
    /// The service's clock when it built the report.
    pub now: u64,
    pub vaults: Vec<VaultReport>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct VaultReport {
    pub vault: String,
    /// `NoPeers`, `Syncing`, `InSync` or `Paused`.
    pub status: String,
    /// The node marked an author of the vault as forked.
    pub forked: bool,
    /// Every valid member, this device included.
    pub member_count: usize,
    /// The records this node keeps for the vault, quarantine included (`Fingerprint::records`).
    pub record_count: u64,
    /// The first 8 hex digits of the vault's fingerprint (`Fingerprint::short`); empty from an
    /// older service.
    #[serde(default)]
    pub fingerprint: String,
    /// Every other valid member.
    pub members: Vec<MemberReport>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct MemberReport {
    pub peer: String,
    pub name: Option<String>,
    /// The last time this node held every record the member had offered (also from before a
    /// restart, `health_file.rs`).
    pub received_all_at: Option<u64>,
    /// The last time a vector of the member, received at that time, covered this node's complete
    /// copy (`peer_had_all_at` of core; also from before a restart, `health_file.rs`).
    pub peer_has_all_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct VaultLine {
    pub vault: String,
    pub name: String,
}

// Hand-written, so a password or an invite code never reaches a log line or a test failure.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::Status => f.write_str("Status"),
            Request::AllowRelay { vault, on } => f
                .debug_struct("AllowRelay")
                .field("vault", vault)
                .field("on", on)
                .finish(),
            Request::Unlock { .. } => f.write_str("Unlock { .. }"),
            Request::ListVaults => f.write_str("ListVaults"),
            Request::CreateInvite { vault, sync_wait } => f
                .debug_struct("CreateInvite")
                .field("vault", vault)
                .field("sync_wait", sync_wait)
                .finish(),
            Request::Confirm { request, allow } => f
                .debug_struct("Confirm")
                .field("request", request)
                .field("allow", allow)
                .finish(),
            Request::Join { .. } => f.write_str("Join { .. }"),
            Request::RelayConsent { yes } => {
                f.debug_struct("RelayConsent").field("yes", yes).finish()
            }
        }
    }
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reply::Status(report) => f.debug_tuple("Status").field(report).finish(),
            Reply::Done => f.write_str("Done"),
            Reply::Unlocked => f.write_str("Unlocked"),
            Reply::Vaults { vaults } => f.debug_struct("Vaults").field("vaults", vaults).finish(),
            Reply::InviteCode { expires_at, .. } => f
                .debug_struct("InviteCode")
                .field("expires_at", expires_at)
                .finish_non_exhaustive(),
            Reply::JoinRequested {
                request,
                device_name,
                sas,
                relayed,
            } => f
                .debug_struct("JoinRequested")
                .field("request", request)
                .field("device_name", device_name)
                .field("sas", sas)
                .field("relayed", relayed)
                .finish(),
            Reply::Admitted => f.write_str("Admitted"),
            Reply::Synced => f.write_str("Synced"),
            Reply::NotSyncedYet { reason } => f
                .debug_struct("NotSyncedYet")
                .field("reason", reason)
                .finish(),
            Reply::RelayConsentNeeded => f.write_str("RelayConsentNeeded"),
            Reply::Sas { sas } => f.debug_struct("Sas").field("sas", sas).finish(),
            Reply::Joined { vault } => f.debug_struct("Joined").field("vault", vault).finish(),
            Reply::Error { kind, message } => f
                .debug_struct("Error")
                .field("kind", kind)
                .field("message", message)
                .finish(),
        }
    }
}

/// The JSON of `msg` in a zeroizing buffer. The size is counted first, so the buffer never
/// grows (a reallocation would leave an unzeroized copy of a secret behind).
pub fn encode<T: Serialize>(msg: &T) -> serde_json::Result<Zeroizing<Vec<u8>>> {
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
    let mut buf = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *buf, msg)?;
    Ok(buf)
}

/// Encodes `msg` and writes it as one frame.
pub async fn send<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let body = encode(msg).map_err(io::Error::other)?;
    write_frame(w, &body).await
}

/// Reads one frame and decodes it. `None` when the stream ends before a frame; `InvalidData`
/// for a frame that is not a `T`. The error text never quotes the frame.
pub async fn recv<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    let Some(frame) = read_frame(r).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&frame).map(Some).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "a frame that is not a control message",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_carry_a_type_tag() {
        let req = Request::AllowRelay {
            vault: "ab".repeat(32),
            on: true,
        };
        let json: serde_json::Value = serde_json::from_slice(&encode(&req).unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type": "AllowRelay", "vault": "ab".repeat(32), "on": true})
        );
        let reply = Reply::Status(StatusReport {
            device_id: "cd".repeat(32),
            device_name: "node".into(),
            now: 5,
            vaults: vec![],
        });
        let json: serde_json::Value = serde_json::from_slice(&encode(&reply).unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type": "Status", "device_id": "cd".repeat(32),
                "device_name": "node", "now": 5, "vaults": []})
        );
        let back: Reply = serde_json::from_value(json).unwrap();
        assert_eq!(back, reply);
        let err: Reply =
            serde_json::from_str(r#"{"type":"Error","kind":"Busy","message":"not now"}"#).unwrap();
        assert_eq!(
            err,
            Reply::Error {
                kind: ErrorKind::Busy,
                message: "not now".into()
            }
        );
    }

    #[test]
    fn debug_never_shows_a_password_or_a_code() {
        let unlock = Request::Unlock {
            password: HexSecret::encode("hunter2"),
        };
        let join = Request::Join {
            code: HexSecret::encode("p2pass-code"),
        };
        let code = Reply::InviteCode {
            code: HexSecret::encode("p2pass-code"),
            expires_at: 9,
        };
        let hex = |s: &str| hex::encode(s);
        for text in [
            format!("{unlock:?}"),
            format!("{join:?}"),
            format!("{code:?}"),
            format!("{:?}", HexSecret::encode("hunter2")),
        ] {
            for secret in ["hunter2", "p2pass-code"] {
                assert!(
                    !text.contains(secret) && !text.contains(&hex(secret)),
                    "{text}"
                );
            }
        }
    }

    /// A secret that JSON must escape when it is sent as text.
    const ODD: &str = "a\"b\\c\nd é ü";

    /// `msg` through a frame and back.
    async fn round_trip<T: Serialize + DeserializeOwned>(msg: &T) -> (Zeroizing<Vec<u8>>, T) {
        let body = encode(msg).unwrap();
        let mut wire = Vec::new();
        write_frame(&mut wire, &body).await.unwrap();
        let back = recv::<_, T>(&mut &wire[..]).await.unwrap().unwrap();
        (body, back)
    }

    // F3: a secret crosses the socket with no JSON escape, so serde_json borrows it from the
    // zeroized frame and never copies it into its own scratch buffer.
    #[tokio::test]
    async fn secrets_cross_the_socket_without_an_escape() {
        let unlock = Request::Unlock {
            password: HexSecret::encode(ODD),
        };
        let join = Request::Join {
            code: HexSecret::encode(ODD),
        };
        for req in [unlock, join] {
            let (body, back) = round_trip(&req).await;
            assert!(!body.contains(&b'\\'), "{}", String::from_utf8_lossy(&body));
            assert_eq!(back, req);
            let (Request::Unlock { password: secret } | Request::Join { code: secret }) = back
            else {
                panic!("not a secret request");
            };
            assert_eq!(secret.decode().unwrap().as_str(), ODD);
        }
        let code = Reply::InviteCode {
            code: HexSecret::encode(ODD),
            expires_at: 9,
        };
        let (body, back) = round_trip(&code).await;
        assert!(!body.contains(&b'\\'), "{}", String::from_utf8_lossy(&body));
        let Reply::InviteCode { code, expires_at } = back else {
            panic!("not an invite code");
        };
        assert_eq!((code.decode().unwrap().as_str(), expires_at), (ODD, 9));
    }

    // F3: an escaped secret would pass through serde_json's scratch buffer: the frame is
    // refused, and the error text does not quote it.
    #[tokio::test]
    async fn recv_refuses_an_escaped_secret() {
        for body in [
            br#"{"type":"Unlock","password":"\u0037\u0030"}"#.as_slice(),
            br#"{"type":"Join","code":"70\n77"}"#.as_slice(),
            br#"{"type":"InviteCode","code":"\"7077\"","expires_at":1}"#.as_slice(),
        ] {
            let mut wire = Vec::new();
            write_frame(&mut wire, body).await.unwrap();
            let err = if std::str::from_utf8(body).unwrap().contains("InviteCode") {
                recv::<_, Reply>(&mut &wire[..]).await.unwrap_err()
            } else {
                recv::<_, Request>(&mut &wire[..]).await.unwrap_err()
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(!err.to_string().contains("70"), "{err}");
        }
    }

    #[tokio::test]
    async fn recv_refuses_a_frame_that_is_not_a_message() {
        let mut wire = Vec::new();
        write_frame(&mut wire, br#"{"type":"Nope","password":"hunter2"}"#)
            .await
            .unwrap();
        let err = recv::<_, Request>(&mut &wire[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!err.to_string().contains("hunter2"), "{err}");
    }
}
