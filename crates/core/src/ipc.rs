//! The framing of the local sockets (design §4.4a, spec §9.1): a `u32` length in native byte
//! order, then that many bytes of UTF-8 JSON, at most [`MAX_FRAME`] bytes. A malformed or
//! oversize frame closes the connection. Two sockets use it: the control socket of the backup
//! node and the `ext.sock` of the desktop. [`HexSecret`] is the type of a secret on both.

use std::fmt;
use std::io;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

/// The longest frame body in bytes (1 MiB).
pub const MAX_FRAME: usize = 1 << 20;

/// Reads one frame. `None` when the stream ends before a length; `InvalidData` for a length over
/// [`MAX_FRAME`] (nothing of the body is read); `UnexpectedEof` when the stream ends inside the
/// length or the body. The body buffer is zeroized on drop: a frame can hold a password.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    let first = r.read(&mut len).await?;
    if first == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len[first..]).await?;
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a frame of {len} bytes is over the limit of {MAX_FRAME}"),
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// Writes one frame and flushes. `InvalidInput` for a body over [`MAX_FRAME`] (nothing is
/// written).
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "a frame of {} bytes is over the limit of {MAX_FRAME}",
                body.len()
            ),
        ));
    }
    // MAX_FRAME fits in a u32.
    let len = (body.len() as u32).to_ne_bytes();
    w.write_all(&len).await?;
    w.write_all(body).await?;
    w.flush().await
}

/// A secret on the control socket (the master password, an invite code): the lower-case hex of
/// its UTF-8 bytes (finding F3). A hex string has no JSON escape, so serde_json borrows it from
/// the frame, which `read_frame` zeroizes, and never copies it into its own scratch buffer,
/// which nothing zeroizes. A string that has an escape is refused as a malformed frame. The
/// text is in a zeroizing buffer of exact size; [`HexSecret::decode`] gives the secret in another.
#[derive(Clone, PartialEq, Eq)]
pub struct HexSecret(Zeroizing<String>);

impl HexSecret {
    /// The hex of `secret`.
    pub fn encode(secret: &str) -> HexSecret {
        let mut buf = Zeroizing::new(vec![0; secret.len() * 2]);
        hex::encode_to_slice(secret.as_bytes(), &mut buf)
            .expect("the buffer has twice the length of the secret");
        // The buffer moves into the string: no copy.
        let text = String::from_utf8(std::mem::take(&mut *buf)).expect("hex digits are ASCII");
        HexSecret(Zeroizing::new(text))
    }

    /// The secret; `None` when the text is not lower-case hex of UTF-8 bytes. The secret is
    /// never outside a zeroizing buffer, also on the error paths.
    pub fn decode(&self) -> Option<Zeroizing<String>> {
        let text = self.0.as_bytes();
        let lower_hex = text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !lower_hex || !text.len().is_multiple_of(2) {
            return None;
        }
        let mut bytes = Zeroizing::new(vec![0; text.len() / 2]);
        hex::decode_to_slice(text, &mut bytes).ok()?;
        match String::from_utf8(std::mem::take(&mut *bytes)) {
            Ok(secret) => Some(Zeroizing::new(secret)),
            Err(e) => {
                e.into_bytes().zeroize();
                None
            }
        }
    }

    /// Any text as the hex (a test of a client that sends a bad one).
    #[cfg(any(test, feature = "testutil"))]
    pub fn from_text(text: &str) -> HexSecret {
        HexSecret(Zeroizing::new(text.to_owned()))
    }
}

impl fmt::Debug for HexSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HexSecret(..)")
    }
}

impl Serialize for HexSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HexSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<HexSecret, D::Error> {
        /// Takes only a string that borrows from the input: one with no escape.
        struct Borrowed;

        impl<'de> Visitor<'de> for Borrowed {
            type Value = HexSecret;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a hex string without escapes")
            }

            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<HexSecret, E> {
                Ok(HexSecret(Zeroizing::new(v.to_owned())))
            }

            // An escaped string: the error text never quotes it.
            fn visit_str<E: de::Error>(self, _: &str) -> Result<HexSecret, E> {
                Err(E::custom("a secret with a JSON escape"))
            }

            fn visit_string<E: de::Error>(self, mut v: String) -> Result<HexSecret, E> {
                v.zeroize();
                Err(E::custom("a secret with a JSON escape"))
            }
        }

        deserializer.deserialize_str(Borrowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(len: usize) -> Vec<u8> {
        u32::try_from(len).unwrap().to_ne_bytes().to_vec()
    }

    #[tokio::test]
    async fn frame_round_trips() {
        let mut wire = Vec::new();
        write_frame(&mut wire, br#"{"type":"Status"}"#)
            .await
            .unwrap();
        write_frame(&mut wire, b"").await.unwrap();
        let mut big = vec![b'x'; MAX_FRAME];
        big[0] = b'"';
        write_frame(&mut wire, &big).await.unwrap();
        // The length is a native-endian u32 in front of the body.
        assert_eq!(wire[..4], header(17)[..]);
        let mut r = &wire[..];
        assert_eq!(
            read_frame(&mut r).await.unwrap().unwrap()[..],
            br#"{"type":"Status"}"#[..]
        );
        assert!(read_frame(&mut r).await.unwrap().unwrap().is_empty());
        assert_eq!(read_frame(&mut r).await.unwrap().unwrap()[..], big[..]);
        assert!(read_frame(&mut r).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn oversize_frame_is_invalid_data() {
        let mut wire = header(MAX_FRAME + 1);
        wire.extend_from_slice(b"rest");
        let err = read_frame(&mut &wire[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let mut out = Vec::new();
        let err = write_frame(&mut out, &vec![0u8; MAX_FRAME + 1])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn eof_before_a_length_is_none() {
        assert!(read_frame(&mut &b""[..]).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn eof_inside_a_frame_is_an_error() {
        // Inside the body.
        let mut wire = header(10);
        wire.extend_from_slice(b"abc");
        let err = read_frame(&mut &wire[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        // Inside the length.
        let err = read_frame(&mut &header(10)[..2]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_secret_that_is_not_lower_case_hex_of_utf8_does_not_decode() {
        assert_eq!(HexSecret::encode("").decode().unwrap().as_str(), "");
        assert_eq!(HexSecret::encode("pw").0.as_str(), "7077");
        for bad in ["zz", "707", "7O77", "7A77", "ff", "c3", " 7077"] {
            assert!(HexSecret::from_text(bad).decode().is_none(), "{bad:?}");
        }
    }
}
