//! TOTP codes (RFC 6238) from a bare base32 secret or an `otpauth://totp/...` URI.
//!
//! Supported: HMAC-SHA1 (default), SHA256 and SHA512; 6 or 8 digits (default 6); a period of
//! 1 to 300 seconds (default 30). Every failure is `Error::Schema` with a fixed message: no
//! message quotes the input, because the input holds the secret.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::{Error, Result};

const DEFAULT_PERIOD: u64 = 30;
const MAX_PERIOD: u64 = 300;

#[derive(Clone, Copy)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

struct Params {
    secret: Zeroizing<String>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

/// The TOTP code for `secret` at `unix_s`, and the seconds left in the current period.
///
/// `secret` is a base32 string (case, spaces and `=` padding are free) or an `otpauth://totp`
/// URI with `secret`, and optional `digits`, `period` and `algorithm` parameters.
pub fn code(secret: &str, unix_s: u64) -> Result<(String, u32)> {
    let params = parse(secret)?;
    let key = base32_decode(&params.secret)?;
    let counter = (unix_s / params.period).to_be_bytes();
    let mac = match params.algorithm {
        Algorithm::Sha1 => hmac_bytes::<Hmac<Sha1>>(&key, &counter),
        Algorithm::Sha256 => hmac_bytes::<Hmac<Sha256>>(&key, &counter),
        Algorithm::Sha512 => hmac_bytes::<Hmac<Sha512>>(&key, &counter),
    };
    // RFC 4226 §5.3 dynamic truncation.
    let offset = usize::from(mac[mac.len() - 1] & 0x0f);
    let word = u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff;
    let value = word % 10u32.pow(params.digits);
    let left = params.period - unix_s % params.period;
    let width = params.digits as usize;
    // `left` is at most MAX_PERIOD.
    Ok((format!("{value:0width$}"), left as u32))
}

fn hmac_bytes<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

fn parse(input: &str) -> Result<Params> {
    let mut params = Params {
        secret: Zeroizing::new(String::new()),
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: DEFAULT_PERIOD,
    };
    let Some(uri) = strip_prefix_ignore_case(input.trim(), "otpauth://") else {
        params.secret = Zeroizing::new(input.to_owned());
        return Ok(params);
    };
    let (path, query) = uri
        .split_once('?')
        .ok_or_else(|| schema("otpauth URI has no secret"))?;
    let kind = path.split('/').next().unwrap_or("");
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(schema("only otpauth://totp URIs are supported"));
    }
    let query = query.split_once('#').map_or(query, |(q, _)| q);
    let mut secret = None;
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        match name.to_ascii_lowercase().as_str() {
            "secret" if secret.is_none() => secret = Some(percent_decode(value)?),
            "digits" => {
                params.digits = match value {
                    "6" => 6,
                    "8" => 8,
                    _ => return Err(schema("digits must be 6 or 8")),
                }
            }
            "period" => {
                params.period = match value.parse::<u64>() {
                    Ok(p) if (1..=MAX_PERIOD).contains(&p) => p,
                    _ => return Err(schema("period must be 1 to 300 seconds")),
                }
            }
            "algorithm" => {
                params.algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => Algorithm::Sha1,
                    "SHA256" => Algorithm::Sha256,
                    "SHA512" => Algorithm::Sha512,
                    _ => return Err(schema("algorithm must be SHA1, SHA256 or SHA512")),
                }
            }
            _ => {}
        }
    }
    params.secret = secret.ok_or_else(|| schema("otpauth URI has no secret"))?;
    Ok(params)
}

fn schema(message: &str) -> Error {
    Error::Schema(message.into())
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Percent-decodes a query value into a zeroizing string.
fn percent_decode(value: &str) -> Result<Zeroizing<String>> {
    let bytes = value.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .ok_or_else(|| schema("bad percent-encoding"))?;
                let digit = |b: u8| char::from(b).to_digit(16);
                match (digit(hex[0]), digit(hex[1])) {
                    (Some(hi), Some(lo)) => out.push((hi * 16 + lo) as u8),
                    _ => return Err(schema("bad percent-encoding")),
                }
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    // Validate in place and copy from the borrowed slice: `out` is zeroized on every path.
    let text = std::str::from_utf8(&out).map_err(|_| schema("secret is not valid text"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// RFC 4648 base32 decode. Case-insensitive; whitespace anywhere and `=` padding at the end are
/// ignored. Trailing bits that do not fill a byte are dropped.
fn base32_decode(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let invalid = || schema("secret is not valid base32");
    let trimmed = text.trim_end_matches(|c: char| c == '=' || c.is_whitespace());
    let mut out = Zeroizing::new(Vec::with_capacity(trimmed.len() * 5 / 8 + 1));
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in trimmed.chars().filter(|c| !c.is_whitespace()) {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(invalid()),
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err(invalid());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    const SHA1_SECRET: &str = "12345678901234567890";
    const SHA256_SECRET: &str = "12345678901234567890123456789012";
    const SHA512_SECRET: &str = "1234567890123456789012345678901234567890123456789012345678901234";

    fn b32(bytes: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(A[((acc >> bits) & 31) as usize]));
            }
        }
        if bits > 0 {
            out.push(char::from(A[((acc << (5 - bits)) & 31) as usize]));
        }
        out
    }

    fn uri(secret: &str, algorithm: &str) -> String {
        format!(
            "otpauth://totp/x?secret={}&digits=8&algorithm={algorithm}",
            b32(secret.as_bytes())
        )
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        // secret ASCII "12345678901234567890" = base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, 8 digits
        assert_eq!(
            b32(SHA1_SECRET.as_bytes()),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        for (t, want) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            let uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
            assert_eq!(code(uri, t).unwrap().0, want);
        }
    }

    #[test]
    fn rfc6238_sha256_vectors() {
        for (t, want) in [
            (59, "46119246"),
            (1111111109, "68084774"),
            (1111111111, "67062674"),
            (1234567890, "91819424"),
            (2000000000, "90698825"),
            (20000000000, "77737706"),
        ] {
            assert_eq!(code(&uri(SHA256_SECRET, "SHA256"), t).unwrap().0, want);
        }
    }

    #[test]
    fn rfc6238_sha512_vectors() {
        for (t, want) in [
            (59, "90693936"),
            (1111111109, "25091201"),
            (1111111111, "99943326"),
            (1234567890, "93441116"),
            (2000000000, "38618901"),
            (20000000000, "47863826"),
        ] {
            assert_eq!(code(&uri(SHA512_SECRET, "sha512"), t).unwrap().0, want);
        }
    }

    #[test]
    fn totp_seconds_left() {
        let s = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(code(s, 59).unwrap().1, 1);
        assert_eq!(code(s, 60).unwrap().1, 30);
        assert_eq!(code(s, 30).unwrap().1, 30);
        let with_period = format!("otpauth://totp/x?secret={s}&period=60");
        assert_eq!(code(&with_period, 59).unwrap().1, 1);
        assert_eq!(code(&with_period, 61).unwrap().1, 59);
    }

    #[test]
    fn bare_secret_defaults_and_forms() {
        // Default: SHA1, 6 digits, 30 s. 94287082 at t=59 gives 287082 with 6 digits.
        let bare = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(code(bare, 59).unwrap().0, "287082");
        // Lowercase, spaces and padding are accepted.
        assert_eq!(
            code("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59)
                .unwrap()
                .0,
            "287082"
        );
        assert_eq!(code(&format!("{bare}======"), 59).unwrap().0, "287082");
        // Percent-encoded spaces in a URI secret, label with a path and an issuer.
        let uri = "otpauth://totp/Example:alice%40x.org?issuer=Example&secret=GEZDGNBV%20GY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(code(uri, 59).unwrap().0, "287082");
    }

    #[test]
    fn invalid_input_is_a_schema_error_that_hides_the_secret() {
        let secret = "GEZDGNBVGY3TQOJQ";
        let bad = [
            "".to_string(),
            "   ".to_string(),
            "not base32 !!1".to_string(),
            "otpauth://totp/x".to_string(),
            "otpauth://totp/x?secret=".to_string(),
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ".to_string(),
            format!("otpauth://totp/x?secret={secret}&digits=7"),
            format!("otpauth://totp/x?secret={secret}&digits=abc"),
            format!("otpauth://totp/x?secret={secret}&period=0"),
            format!("otpauth://totp/x?secret={secret}&period=301"),
            format!("otpauth://totp/x?secret={secret}&period=x"),
            format!("otpauth://totp/x?secret={secret}&algorithm=MD5"),
            format!("otpauth://totp/x?secret={secret}1&x=%zz"),
            "otpauth://totp/x?secret=GEZD0GNBV".to_string(),
        ];
        for input in bad {
            match code(&input, 59) {
                Err(Error::Schema(msg)) => {
                    assert!(!msg.contains(secret) && !msg.contains("GEZD"), "{msg}");
                }
                other => panic!("{input:?} gave {other:?}"),
            }
        }
        assert!(code(&format!("otpauth://totp/x?secret={secret}&period=300"), 59).is_ok());
        assert!(code(&format!("otpauth://totp/x?secret={secret}&period=1"), 59).is_ok());
    }
}
