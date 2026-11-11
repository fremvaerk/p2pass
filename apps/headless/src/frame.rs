//! The framing of the control socket (design §4.4a, spec §9.1): a `u32` length in native byte
//! order, then that many bytes of UTF-8 JSON, at most [`MAX_FRAME`] bytes. A malformed or
//! oversize frame closes the connection.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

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
}
