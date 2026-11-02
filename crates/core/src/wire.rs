//! Sync wire frames and messages (§5, §6).
//!
//! A frame is a `u32` little-endian length and then that many bytes of canonical CBOR (one
//! [`Msg`]). The length counts the body only and is at most [`FRAME_LIMIT`]. Any malformed or
//! oversize frame is an error, and the caller closes the stream (§5).
//!
//! Errors:
//! - `Error::Transport`: the stream failed or ended (an IO error, run through `classify`).
//! - `Error::Protocol`: a length of 0 or above [`FRAME_LIMIT`] (or above the lower limit of
//!   [`read_msg_limited`]), a body that is not one canonical [`Msg`], or a `device_name` of
//!   more than 512 bytes.
//! - `Error::TooLarge`: a record in a received message of more than `RECORD_LIMIT` bytes, or a
//!   message that [`write_msg`] would send in a frame above [`FRAME_LIMIT`].
//!
//! The record items of a message are opaque bytes here. The session parses them with
//! `Record::from_wire` and `MemberRecord::from_wire`.

use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::record::{RECORD_LIMIT, Record};
use crate::transport::classify;
use crate::{Error, PeerId, Result, Topic, VaultId, codec};

/// Largest frame body in bytes (256 KiB).
pub const FRAME_LIMIT: usize = 262_144;

/// Largest `device_name` in bytes.
const DEVICE_NAME_LIMIT: usize = 512;

/// One message. Externally tagged, encoded as canonical CBOR (`codec`). Byte fields are CBOR
/// byte strings (`ByteBuf`, `ByteArray`), never arrays of integers.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Msg {
    /// First frame of a sync stream: exactly one topic per stream (SQ6).
    Hello {
        vaults: Vec<Topic>,
        device_name: String,
    },
    /// `MemberRecord::to_wire` of each member.
    Members {
        records: Vec<ByteBuf>,
    },
    /// Highest `seq` held per author, sorted by `PeerId`.
    VersionVector {
        vector: Vec<(PeerId, u64)>,
    },
    /// `Record::to_wire` of each record.
    Records {
        items: Vec<ByteBuf>,
        checkpoint: bool,
    },
    Done {
        vector: Vec<(PeerId, u64)>,
    },
    JoinRequest {
        vault_id: VaultId,
        proof: ByteArray<32>,
        enc_key: ByteArray<32>,
        device_name: String,
    },
    JoinAccepted {
        members: Vec<ByteBuf>,
        vault_meta_record: ByteBuf,
        sealed: ByteBuf,
    },
    JoinRejected,
    JoinAck,
    /// Sent before the stream closes when `author` is forked at `seq` (§5, SQ28).
    Forked {
        author: PeerId,
        seq: u64,
    },
}

fn from_io(e: &std::io::Error) -> Error {
    Error::Transport(classify(e))
}

/// A `device_name` above 512 bytes is refused (`Protocol`). Other messages pass.
fn check_device_name(m: &Msg) -> Result<()> {
    if let Msg::Hello { device_name, .. } | Msg::JoinRequest { device_name, .. } = m
        && device_name.len() > DEVICE_NAME_LIMIT
    {
        return Err(Error::Protocol(format!(
            "device name of {} bytes (limit {DEVICE_NAME_LIMIT})",
            device_name.len()
        )));
    }
    Ok(())
}

fn check_record_sizes(items: &[ByteBuf]) -> Result<()> {
    match items.iter().find(|i| i.len() > RECORD_LIMIT) {
        Some(item) => Err(Error::TooLarge {
            size: item.len(),
            limit: RECORD_LIMIT,
        }),
        None => Ok(()),
    }
}

/// Checks a received message beyond its shape: the device name and the record limit (§4.4).
fn check_received(m: &Msg) -> Result<()> {
    check_device_name(m)?;
    match m {
        Msg::Members { records } => check_record_sizes(records),
        Msg::Records { items, .. } => check_record_sizes(items),
        Msg::JoinAccepted {
            members,
            vault_meta_record,
            ..
        } => {
            check_record_sizes(members)?;
            check_record_sizes(std::slice::from_ref(vault_meta_record))
        }
        _ => Ok(()),
    }
}

/// Writes one frame and flushes. A message above [`FRAME_LIMIT`] when encoded is refused
/// (`TooLarge`) and nothing is written. A `device_name` above 512 bytes is refused (`Protocol`).
/// Record sizes are not checked here: the receiver checks them (`read_msg`).
pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, m: &Msg) -> Result<()> {
    check_device_name(m)?;
    let body = codec::to_canonical(m)?;
    if body.len() > FRAME_LIMIT {
        return Err(Error::TooLarge {
            size: body.len(),
            limit: FRAME_LIMIT,
        });
    }
    // One buffer and one write, so the prefix and the body never split across two writes.
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame).await.map_err(|e| from_io(&e))?;
    w.flush().await.map_err(|e| from_io(&e))?;
    Ok(())
}

/// Reads one frame. The length is checked before the body is read or allocated.
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Msg> {
    read_msg_limited(r, FRAME_LIMIT).await
}

/// Reads one frame whose body is at most `limit` bytes (and at most [`FRAME_LIMIT`]): a
/// longer length is `Protocol`, and the body is then not read or allocated. For a frame from a
/// peer that has not proved anything yet (the first frame of an accepted stream).
pub async fn read_msg_limited<R: AsyncRead + Unpin>(r: &mut R, limit: usize) -> Result<Msg> {
    let limit = limit.min(FRAME_LIMIT);
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await.map_err(|e| from_io(&e))?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 {
        return Err(Error::Protocol("empty frame".into()));
    }
    if len > limit {
        return Err(Error::Protocol(format!(
            "frame of {len} bytes (limit {limit})"
        )));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.map_err(|e| from_io(&e))?;
    let msg: Msg = codec::from_canonical(&body).map_err(|e| match e {
        Error::Schema(why) => Error::Protocol(format!("malformed message: {why}")),
        other => other,
    })?;
    check_received(&msg)?;
    Ok(msg)
}

/// Length of a CBOR head (type and argument) for the value `n`.
fn cbor_head_len(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Packs records into `Records` frames: greedy, in input order. A frame is closed when the next
/// record would make its encoded body larger than [`FRAME_LIMIT`]. Every frame carries
/// `checkpoint`. A record is at most `RECORD_LIMIT` bytes, so it always fits a frame alone.
pub fn pack_records(recs: &[Record], checkpoint: bool) -> Vec<Msg> {
    // The encoded size of a frame is `fixed` (the map heads, the tags, the flag) plus the head
    // of the item list (it grows with the item count) plus each item as a byte string.
    let empty = Msg::Records {
        items: Vec::new(),
        checkpoint,
    };
    let empty_len = codec::to_canonical(&empty)
        .expect("an empty Records message encodes")
        .len();
    let fixed = empty_len - cbor_head_len(0);
    let frame_len = |count: usize, item_bytes: usize| fixed + cbor_head_len(count) + item_bytes;

    let mut frames = Vec::new();
    let mut items: Vec<ByteBuf> = Vec::new();
    let mut item_bytes = 0;
    for rec in recs {
        let wire = rec.to_wire();
        let cost = cbor_head_len(wire.len()) + wire.len();
        if !items.is_empty() && frame_len(items.len() + 1, item_bytes + cost) > FRAME_LIMIT {
            frames.push(Msg::Records {
                items: std::mem::take(&mut items),
                checkpoint,
            });
            item_bytes = 0;
        }
        item_bytes += cost;
        items.push(ByteBuf::from(wire));
    }
    if !items.is_empty() {
        frames.push(Msg::Records { items, checkpoint });
    }
    frames
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use ciborium::Value;
    use tokio::io::ReadBuf;

    use super::*;
    use crate::record::RECORD_LIMIT;
    use crate::testutil::{record_of_wire_size, record_of_wire_size_unchecked};
    use crate::transport::io_error;
    use crate::{Error, TransportError, codec};

    const NAME_LIMIT: usize = 512;

    fn peer(n: u8) -> PeerId {
        PeerId([n; 32])
    }

    fn bytes(n: usize, fill: u8) -> ByteBuf {
        ByteBuf::from(vec![fill; n])
    }

    /// One message of every variant.
    fn every_msg() -> Vec<Msg> {
        vec![
            Msg::Hello {
                vaults: vec![Topic([1; 32])],
                device_name: "Anna's laptop".into(),
            },
            Msg::Members {
                records: vec![bytes(300, 2), bytes(5, 3)],
            },
            Msg::VersionVector {
                vector: vec![(peer(1), 7), (peer(2), u64::MAX)],
            },
            Msg::Records {
                items: vec![bytes(1000, 4), bytes(0, 5)],
                checkpoint: true,
            },
            Msg::Records {
                items: vec![],
                checkpoint: false,
            },
            Msg::Done {
                vector: vec![(peer(3), 0)],
            },
            Msg::JoinRequest {
                vault_id: VaultId([6; 32]),
                proof: ByteArray::new([7; 32]),
                enc_key: ByteArray::new([8; 32]),
                device_name: "phone".into(),
            },
            Msg::JoinAccepted {
                members: vec![bytes(200, 9)],
                vault_meta_record: bytes(100, 10),
                sealed: bytes(150, 11),
            },
            Msg::JoinRejected,
            Msg::JoinAck,
            Msg::Forked {
                author: peer(12),
                seq: 99,
            },
        ]
    }

    /// A frame made by hand: the length prefix of `body`, then `body`. No checks.
    fn raw_frame(body: &[u8]) -> Vec<u8> {
        let mut f = (body.len() as u32).to_le_bytes().to_vec();
        f.extend_from_slice(body);
        f
    }

    /// A frame made by hand from a message, skipping the checks of `write_msg`.
    fn frame_of(m: &impl Serialize) -> Vec<u8> {
        raw_frame(&codec::to_canonical(m).unwrap())
    }

    async fn read_one(frame: &[u8]) -> Result<Msg> {
        let mut r = frame;
        read_msg(&mut r).await
    }

    async fn written(m: &Msg) -> Vec<u8> {
        let mut buf = Vec::new();
        write_msg(&mut buf, m).await.unwrap();
        buf
    }

    /// Reader that serves a 4 byte prefix and then fails on any request for more.
    struct PrefixOnly {
        prefix: [u8; 4],
        pos: usize,
        body_requests: usize,
    }

    impl PrefixOnly {
        fn new(len: u32) -> Self {
            Self {
                prefix: len.to_le_bytes(),
                pos: 0,
                body_requests: 0,
            }
        }
    }

    impl tokio::io::AsyncRead for PrefixOnly {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos >= 4 {
                self.body_requests += 1;
                return Poll::Ready(Err(io::Error::other("the body was requested")));
            }
            let n = (4 - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    /// Reader and writer that fail every call, with a plain IO error or a transport error.
    struct Failing {
        kind: io::ErrorKind,
        transport: Option<TransportError>,
    }

    impl Failing {
        fn kind(kind: io::ErrorKind) -> Self {
            Self {
                kind,
                transport: None,
            }
        }

        fn transport(e: TransportError) -> Self {
            Self {
                kind: io::ErrorKind::Other,
                transport: Some(e),
            }
        }

        fn err(&self) -> io::Error {
            match &self.transport {
                Some(t) => io_error(t.clone()),
                None => io::Error::from(self.kind),
            }
        }
    }

    impl tokio::io::AsyncRead for Failing {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(self.err()))
        }
    }

    impl tokio::io::AsyncWrite for Failing {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(self.err()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A `JoinAccepted` whose encoded body is exactly `target` bytes.
    fn join_accepted_of_body_len(target: usize) -> Msg {
        let make = |n: usize| Msg::JoinAccepted {
            members: vec![],
            vault_meta_record: ByteBuf::new(),
            sealed: bytes(n, 7),
        };
        // A bstr head is 5 bytes for every length from 65,536 on, so one correction is exact.
        let probe = 100_000;
        let len = codec::to_canonical(&make(probe)).unwrap().len();
        let m = make(probe + target - len);
        assert_eq!(codec::to_canonical(&m).unwrap().len(), target);
        m
    }

    #[tokio::test]
    async fn roundtrip_every_msg() {
        let msgs = every_msg();
        let mut buf = Vec::new();
        for m in &msgs {
            write_msg(&mut buf, m).await.unwrap();
        }
        let mut r = &buf[..];
        for m in &msgs {
            assert_eq!(&read_msg(&mut r).await.unwrap(), m);
        }
        // The stream is used up: the next read is a clean close.
        assert!(matches!(
            read_msg(&mut r).await,
            Err(Error::Transport(TransportError::Closed))
        ));
    }

    #[tokio::test]
    async fn frame_is_a_little_endian_length_and_a_canonical_body() {
        for m in every_msg() {
            let buf = written(&m).await;
            let body = codec::to_canonical(&m).unwrap();
            assert_eq!(buf[..4], (body.len() as u32).to_le_bytes());
            assert_eq!(buf[4..], body[..]);
        }
    }

    #[tokio::test]
    async fn oversize_length_prefix_rejected_without_alloc() {
        for len in [FRAME_LIMIT as u32 + 1, u32::MAX] {
            let mut r = PrefixOnly::new(len);
            let err = read_msg(&mut r).await.unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{len}: {err:?}");
            assert_eq!(r.body_requests, 0, "{len}: the body was read");
        }
    }

    #[tokio::test]
    async fn length_prefix_at_the_limit_is_accepted() {
        // 262,144 passes the check, so the reader goes on to the body and finds none.
        let mut r = PrefixOnly::new(FRAME_LIMIT as u32);
        assert!(matches!(
            read_msg(&mut r).await,
            Err(Error::Transport(TransportError::Other(_)))
        ));
        assert_eq!(r.body_requests, 1);
        // The same on a stream that ends after the prefix.
        assert!(matches!(
            read_one(&(FRAME_LIMIT as u32).to_le_bytes()).await,
            Err(Error::Transport(TransportError::Closed))
        ));
    }

    #[tokio::test]
    async fn limited_read_refuses_a_longer_prefix_without_reading_the_body() {
        // 4 KiB + 1 under a 4 KiB limit: refused at the prefix, the body is never requested.
        let mut r = PrefixOnly::new(4_097);
        let err = read_msg_limited(&mut r, 4_096).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");
        assert_eq!(r.body_requests, 0, "the body was read");
        // At the limit the reader goes on to the body.
        let mut r = PrefixOnly::new(4_096);
        assert!(matches!(
            read_msg_limited(&mut r, 4_096).await,
            Err(Error::Transport(TransportError::Other(_)))
        ));
        assert_eq!(r.body_requests, 1);
        // A frame under the limit reads as with `read_msg`.
        let hello = Msg::Hello {
            vaults: vec![Topic([1; 32])],
            device_name: "laptop".into(),
        };
        let buf = written(&hello).await;
        assert_eq!(read_msg_limited(&mut &buf[..], 4_096).await.unwrap(), hello);
    }

    #[tokio::test]
    async fn frame_of_exactly_frame_limit_roundtrips_and_one_more_is_refused() {
        let m = join_accepted_of_body_len(FRAME_LIMIT);
        let buf = written(&m).await;
        assert_eq!(buf.len(), 4 + FRAME_LIMIT);
        assert_eq!(read_one(&buf).await.unwrap(), m);

        let too_big = join_accepted_of_body_len(FRAME_LIMIT + 1);
        let mut out = Vec::new();
        let err = write_msg(&mut out, &too_big).await.unwrap_err();
        assert!(
            matches!(
                err,
                Error::TooLarge {
                    size,
                    limit: FRAME_LIMIT
                } if size == FRAME_LIMIT + 1
            ),
            "{err:?}"
        );
        assert!(out.is_empty(), "nothing is written for a refused frame");
    }

    #[tokio::test]
    async fn empty_frame_rejected() {
        let err = read_one(&0u32.to_le_bytes()).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");
    }

    #[tokio::test]
    async fn malformed_cbor_rejected() {
        let join_rejected = codec::to_canonical(&Msg::JoinRejected).unwrap();
        let mut trailing = join_rejected.clone();
        trailing.push(0x00);
        // "JoinRejected" with a length head that is longer than needed (0x78 0x0c, not 0x6c).
        let mut long_head = vec![0x78, 0x0c];
        long_head.extend_from_slice(b"JoinRejected");
        // Same text as an indefinite length string.
        let mut indefinite = vec![0x7f, 0x6c];
        indefinite.extend_from_slice(b"JoinRejected");
        indefinite.push(0xff);

        let bodies: Vec<(&str, Vec<u8>)> = vec![
            ("break code", vec![0xff]),
            ("map cut short", vec![0xa1]),
            ("reserved byte", vec![0x1c]),
            ("trailing bytes", trailing),
            ("long length head", long_head),
            ("indefinite length", indefinite),
            ("integer", codec::to_canonical(&5u8).unwrap()),
            ("empty array", vec![0x80]),
            ("null", vec![0xf6]),
        ];
        for (name, body) in bodies {
            let err = read_one(&raw_frame(&body)).await.unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{name}: {err:?}");
        }
        // Control: the same frame with a good body is read.
        assert_eq!(
            read_one(&raw_frame(&join_rejected)).await.unwrap(),
            Msg::JoinRejected
        );
    }

    #[tokio::test]
    async fn wrong_field_types_rejected() {
        #[derive(Serialize)]
        enum Bad {
            JoinRequest {
                vault_id: VaultId,
                proof: ByteBuf,
                enc_key: ByteArray<32>,
                device_name: String,
            },
            Hello {
                vaults: Vec<Topic>,
                device_name: u8,
            },
            Forked {
                author: PeerId,
                seq: String,
            },
        }
        let join = |proof_len: usize| Bad::JoinRequest {
            vault_id: VaultId([1; 32]),
            proof: bytes(proof_len, 2),
            enc_key: ByteArray::new([3; 32]),
            device_name: "x".into(),
        };
        // The same fields with `proof` as an array of 32 integers, not a byte string.
        #[derive(Serialize)]
        enum ArrayProof {
            JoinRequest {
                vault_id: VaultId,
                proof: [u8; 32],
                enc_key: ByteArray<32>,
                device_name: String,
            },
        }
        let array_proof = frame_of(&ArrayProof::JoinRequest {
            vault_id: VaultId([1; 32]),
            proof: [2; 32],
            enc_key: ByteArray::new([3; 32]),
            device_name: "x".into(),
        });
        // Control: a 32 byte proof is good.
        assert!(matches!(
            read_one(&frame_of(&join(32))).await,
            Ok(Msg::JoinRequest { .. })
        ));
        for (name, frame) in [
            ("proof of 31 bytes", frame_of(&join(31))),
            ("proof of 33 bytes", frame_of(&join(33))),
            ("proof as array", array_proof),
            (
                "device name as integer",
                frame_of(&Bad::Hello {
                    vaults: vec![],
                    device_name: 1,
                }),
            ),
            (
                "seq as text",
                frame_of(&Bad::Forked {
                    author: peer(1),
                    seq: "9".into(),
                }),
            ),
        ] {
            let err = read_one(&frame).await.unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{name}: {err:?}");
        }
    }

    #[tokio::test]
    async fn unknown_message_tag_rejected() {
        let text = |s: &str| Value::Text(s.into());
        let known_unit = frame_of(&text("JoinRejected"));
        assert_eq!(read_one(&known_unit).await.unwrap(), Msg::JoinRejected);

        let unknown_unit = frame_of(&text("Nope"));
        let unknown_struct = frame_of(&Value::Map(vec![(text("Nope"), Value::Map(vec![]))]));
        // A known tag with the wrong shape is refused as well.
        let known_tag_wrong_shape = frame_of(&text("Hello"));
        let two_tags = frame_of(&Value::Map(vec![
            (text("JoinAck"), Value::Null),
            (text("JoinRejected"), Value::Null),
        ]));
        for (name, frame) in [
            ("unknown unit tag", unknown_unit),
            ("unknown struct tag", unknown_struct),
            ("known tag, wrong shape", known_tag_wrong_shape),
            ("two tags", two_tags),
        ] {
            let err = read_one(&frame).await.unwrap_err();
            assert!(matches!(err, Error::Protocol(_)), "{name}: {err:?}");
        }
    }

    #[tokio::test]
    async fn decode_error_is_protocol_and_io_error_is_transport() {
        // A malformed body is a protocol error.
        let err = read_one(&raw_frame(&[0xff])).await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err:?}");

        // A stream that ends is `Closed`, at every point of a frame.
        let good = written(&Msg::Done {
            vector: vec![(peer(1), 5)],
        })
        .await;
        for cut in 0..good.len() {
            let err = read_one(&good[..cut]).await.unwrap_err();
            assert!(
                matches!(err, Error::Transport(TransportError::Closed)),
                "cut at {cut}: {err:?}"
            );
        }

        // Any other IO error goes through `classify`.
        for (mut r, want) in [
            (
                Failing::kind(io::ErrorKind::UnexpectedEof),
                TransportError::Closed,
            ),
            (
                Failing::kind(io::ErrorKind::ConnectionReset),
                TransportError::Closed,
            ),
            (
                Failing::transport(TransportError::RelayOnly),
                TransportError::RelayOnly,
            ),
            (
                Failing::transport(TransportError::Timeout),
                TransportError::Timeout,
            ),
        ] {
            match read_msg(&mut r).await {
                Err(Error::Transport(got)) => assert_eq!(got, want),
                other => panic!("{other:?}"),
            }
        }
        let mut r = Failing::kind(io::ErrorKind::PermissionDenied);
        assert!(matches!(
            read_msg(&mut r).await,
            Err(Error::Transport(TransportError::Other(_)))
        ));
    }

    #[tokio::test]
    async fn write_io_error_is_transport() {
        for (mut w, want) in [
            (
                Failing::kind(io::ErrorKind::BrokenPipe),
                TransportError::Closed,
            ),
            (
                Failing::transport(TransportError::RelayOnly),
                TransportError::RelayOnly,
            ),
        ] {
            match write_msg(&mut w, &Msg::JoinAck).await {
                Err(Error::Transport(got)) => assert_eq!(got, want),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn join_request_proof_and_enc_key_are_cbor_byte_strings() {
        let m = Msg::JoinRequest {
            vault_id: VaultId([0x11; 32]),
            proof: ByteArray::new([0xaa; 32]),
            enc_key: ByteArray::new([0xbb; 32]),
            device_name: "d".into(),
        };
        let enc = codec::to_canonical(&m).unwrap();
        let has = |needle: &[u8]| enc.windows(needle.len()).any(|w| w == needle);
        let bstr32 = |fill: u8| [&[0x58, 0x20][..], &[fill; 32][..]].concat();
        assert!(has(&bstr32(0xaa)), "proof is not a bstr: {enc:02x?}");
        assert!(has(&bstr32(0xbb)), "enc_key is not a bstr: {enc:02x?}");
        assert!(has(&bstr32(0x11)), "vault_id is not a bstr: {enc:02x?}");
        // No array head for 32 items (0x98 0x20) anywhere.
        assert!(!has(&[0x98, 0x20]), "a 32 item array: {enc:02x?}");

        // The decoded tree agrees: all three fields are byte strings.
        let Value::Map(outer) = codec::from_canonical::<Value>(&enc).unwrap() else {
            panic!("not a map");
        };
        let Value::Map(fields) = &outer[0].1 else {
            panic!("variant body is not a map");
        };
        for key in ["vault_id", "proof", "enc_key"] {
            let (_, v) = fields
                .iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .unwrap_or_else(|| panic!("no field {key}"));
            assert!(
                matches!(v, Value::Bytes(b) if b.len() == 32),
                "{key}: {v:?}"
            );
        }
    }

    #[test]
    fn record_items_are_cbor_byte_strings() {
        let enc = codec::to_canonical(&Msg::Records {
            items: vec![bytes(3, 0x42)],
            checkpoint: false,
        })
        .unwrap();
        // A 3 byte bstr: 0x43 and the bytes. An array of 3 integers would start with 0x83.
        assert!(enc.windows(4).any(|w| w == [0x43, 0x42, 0x42, 0x42]));
    }

    #[tokio::test]
    async fn records_frame_with_two_40k_records_accepted() {
        let recs = vec![
            record_of_wire_size(40 * 1024),
            record_of_wire_size(40 * 1024),
        ];
        let frames = pack_records(&recs, false);
        assert_eq!(frames.len(), 1);
        let buf = written(&frames[0]).await;
        let Msg::Records { items, checkpoint } = read_one(&buf).await.unwrap() else {
            panic!("not a Records frame");
        };
        assert!(!checkpoint);
        assert_eq!(items.len(), 2);
        for (item, rec) in items.iter().zip(&recs) {
            assert_eq!(Record::from_wire(item).unwrap(), *rec);
        }
    }

    #[tokio::test]
    async fn record_of_65537_bytes_in_frame_rejected() {
        let limit_item = ByteBuf::from(record_of_wire_size_unchecked(RECORD_LIMIT));
        let over_item = ByteBuf::from(record_of_wire_size_unchecked(RECORD_LIMIT + 1));
        assert_eq!(limit_item.len(), RECORD_LIMIT);
        assert_eq!(over_item.len(), RECORD_LIMIT + 1);

        // A record at the limit passes.
        let ok = Msg::Records {
            items: vec![limit_item.clone()],
            checkpoint: false,
        };
        assert_eq!(read_one(&written(&ok).await).await.unwrap(), ok);

        let too_large = |err: Error| {
            assert!(
                matches!(
                    err,
                    Error::TooLarge {
                        size: 65_537,
                        limit: 65_536
                    }
                ),
                "{err:?}"
            );
        };
        // One long item among good ones is enough, wherever it stands.
        for items in [
            vec![over_item.clone()],
            vec![limit_item.clone(), over_item.clone()],
            vec![over_item.clone(), limit_item.clone()],
        ] {
            let m = Msg::Records {
                items,
                checkpoint: true,
            };
            too_large(read_one(&written(&m).await).await.unwrap_err());
        }
        // The same limit holds for member records and the join reply.
        let m = Msg::Members {
            records: vec![limit_item.clone(), over_item.clone()],
        };
        too_large(read_one(&written(&m).await).await.unwrap_err());
        let m = Msg::JoinAccepted {
            members: vec![over_item.clone()],
            vault_meta_record: limit_item.clone(),
            sealed: bytes(10, 1),
        };
        too_large(read_one(&written(&m).await).await.unwrap_err());
        let m = Msg::JoinAccepted {
            members: vec![limit_item.clone()],
            vault_meta_record: over_item.clone(),
            sealed: bytes(10, 1),
        };
        too_large(read_one(&written(&m).await).await.unwrap_err());
        let m = Msg::JoinAccepted {
            members: vec![limit_item.clone()],
            vault_meta_record: limit_item,
            sealed: bytes(10, 1),
        };
        assert_eq!(read_one(&written(&m).await).await.unwrap(), m);
    }

    #[tokio::test]
    async fn device_name_is_limited_to_512_bytes() {
        let hello = |name: String| Msg::Hello {
            vaults: vec![Topic([1; 32])],
            device_name: name,
        };
        let join = |name: String| Msg::JoinRequest {
            vault_id: VaultId([1; 32]),
            proof: ByteArray::new([2; 32]),
            enc_key: ByteArray::new([3; 32]),
            device_name: name,
        };
        // 'e' with an acute accent takes 2 bytes: the limit counts bytes, not characters.
        let two_byte_chars = |n: usize| "\u{e9}".repeat(n);
        for make in [hello, join] {
            for ok in ["a".repeat(NAME_LIMIT), two_byte_chars(NAME_LIMIT / 2)] {
                assert_eq!(ok.len(), NAME_LIMIT);
                let m = make(ok);
                assert_eq!(read_one(&written(&m).await).await.unwrap(), m);
            }
            for bad in [
                "a".repeat(NAME_LIMIT + 1),
                two_byte_chars(NAME_LIMIT / 2 + 1),
            ] {
                assert!(bad.len() > NAME_LIMIT);
                let m = make(bad);
                // Refused on write, and nothing is written.
                let mut out = Vec::new();
                let err = write_msg(&mut out, &m).await.unwrap_err();
                assert!(matches!(err, Error::Protocol(_)), "{err:?}");
                assert!(out.is_empty());
                // Refused on read.
                let err = read_one(&frame_of(&m)).await.unwrap_err();
                assert!(matches!(err, Error::Protocol(_)), "{err:?}");
            }
        }
    }

    /// Encoded size of a `Records` frame.
    fn encoded_len(items: &[ByteBuf], checkpoint: bool) -> usize {
        codec::to_canonical(&Msg::Records {
            items: items.to_vec(),
            checkpoint,
        })
        .unwrap()
        .len()
    }

    /// Checks the contract of `pack_records` on one input: order, flag, the limit, and that no
    /// frame could have taken the first item of the next one.
    fn check_packing(recs: &[Record], checkpoint: bool) -> Vec<Msg> {
        let frames = pack_records(recs, checkpoint);
        let mut all = Vec::new();
        let mut frame_items: Vec<Vec<ByteBuf>> = Vec::new();
        for f in &frames {
            let Msg::Records {
                items,
                checkpoint: c,
            } = f
            else {
                panic!("not a Records frame: {f:?}");
            };
            assert_eq!(*c, checkpoint, "every frame carries the flag");
            assert!(!items.is_empty(), "no empty frame");
            assert!(
                encoded_len(items, checkpoint) <= FRAME_LIMIT,
                "frame of {} items is too large",
                items.len()
            );
            all.extend(items.iter().cloned());
            frame_items.push(items.clone());
        }
        let want: Vec<ByteBuf> = recs.iter().map(|r| ByteBuf::from(r.to_wire())).collect();
        assert_eq!(all, want, "records keep their order");
        for pair in frame_items.windows(2) {
            let mut grown = pair[0].clone();
            grown.push(pair[1][0].clone());
            assert!(
                encoded_len(&grown, checkpoint) > FRAME_LIMIT,
                "a frame of {} items had room for one more",
                pair[0].len()
            );
        }
        frames
    }

    #[test]
    fn pack_records_splits_at_frame_limit() {
        let recs: Vec<Record> = (0..10).map(|_| record_of_wire_size(60 * 1024)).collect();
        let frames = check_packing(&recs, true);
        assert!(frames.len() >= 3);
        // 4 records of 60 KiB fit a frame, a fifth does not.
        let counts: Vec<usize> = frames
            .iter()
            .map(|f| match f {
                Msg::Records { items, .. } => items.len(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(counts, [4, 4, 2]);
    }

    #[test]
    fn pack_records_is_greedy_and_exact_for_many_shapes() {
        let small = record_of_wire_size(700);
        let max = record_of_wire_size(RECORD_LIMIT);
        let sizes = [700, RECORD_LIMIT, 20_000, 1_000, 50_000, 800, 65_000];
        let mixed: Vec<Record> = (0..40)
            .map(|i| record_of_wire_size(sizes[i % sizes.len()]))
            .collect();
        let shapes: Vec<Vec<Record>> = vec![
            // Hundreds of items: the array head of the item list grows to 3 bytes.
            vec![small; 1500],
            vec![max.clone(); 9],
            mixed,
            vec![max.clone()],
            vec![max.clone(), max],
        ];
        for recs in &shapes {
            for checkpoint in [false, true] {
                check_packing(recs, checkpoint);
            }
        }
    }

    /// Frames holding `others` and one last record sized to the byte so that the encoded body
    /// is exactly `FRAME_LIMIT`. At the limit they are one frame, one byte more and the last
    /// record starts a frame of its own. This pins the size count at every head length.
    #[test]
    fn pack_records_fills_a_frame_to_the_last_byte() {
        // (size of each other record, how many others). The item count after the last record
        // is 5, 23, 24, 256 and 255, so the head of the item list takes 1, 1, 2, 3 and 2 bytes.
        let cases = [
            (60_000, 4),
            (10_000, 22),
            (10_000, 23),
            (900, 255),
            (900, 254),
        ];
        for (size, count) in cases {
            let other = record_of_wire_size(size);
            let others = vec![other; count];
            let sizes_len = |last: usize| {
                let items: Vec<ByteBuf> = (0..count)
                    .map(|_| bytes(size, 0))
                    .chain([bytes(last, 0)])
                    .collect();
                encoded_len(&items, false)
            };
            // Every `last` from 256 to 65,535 has a 3 byte head, so the size is linear in it.
            let probe = 10_000;
            let last = probe + FRAME_LIMIT - sizes_len(probe);
            assert!(
                (256..RECORD_LIMIT - 1).contains(&last),
                "{size}x{count}: {last}"
            );
            assert_eq!(sizes_len(last), FRAME_LIMIT);

            let mut fit = others.clone();
            fit.push(record_of_wire_size(last));
            let frames = check_packing(&fit, false);
            assert_eq!(
                frames.len(),
                1,
                "{size}x{count}: a frame of exactly the limit"
            );
            let Msg::Records { items, .. } = &frames[0] else {
                unreachable!()
            };
            assert_eq!(encoded_len(items, false), FRAME_LIMIT);

            let mut over = others;
            over.push(record_of_wire_size(last + 1));
            let frames = check_packing(&over, false);
            assert_eq!(frames.len(), 2, "{size}x{count}: one byte over the limit");
            let counts: Vec<usize> = frames
                .iter()
                .map(|f| match f {
                    Msg::Records { items, .. } => items.len(),
                    _ => unreachable!(),
                })
                .collect();
            assert_eq!(counts, [count, 1], "{size}x{count}");
        }
    }

    #[test]
    fn pack_records_of_nothing_is_no_frame() {
        assert!(pack_records(&[], false).is_empty());
        assert!(pack_records(&[], true).is_empty());
    }

    #[tokio::test]
    async fn every_packed_frame_is_written_and_read_back() {
        let recs: Vec<Record> = (0..6).map(|_| record_of_wire_size(RECORD_LIMIT)).collect();
        let frames = pack_records(&recs, false);
        assert_eq!(frames.len(), 2);
        let mut buf = Vec::new();
        for f in &frames {
            write_msg(&mut buf, f).await.unwrap();
        }
        let mut r = &buf[..];
        let mut back = Vec::new();
        for _ in &frames {
            let Msg::Records { items, .. } = read_msg(&mut r).await.unwrap() else {
                panic!("not a Records frame");
            };
            back.extend(items.iter().map(|i| Record::from_wire(i).unwrap()));
        }
        assert_eq!(back, recs);
    }
}
