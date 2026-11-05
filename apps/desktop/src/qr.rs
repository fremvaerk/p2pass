//! The QR code of an invite (Task 9; spec §8: "invite (QR + copyable string)").
//!
//! An invite code is "P2PASS1:" and upper-case base32 with no padding (`Invite::encode`), so
//! every character is in the QR alphanumeric set: the code goes in one alphanumeric segment (5.5
//! bits a character, not 8), at error correction M, in the smallest version that holds it. The
//! image has black modules of 8 × 8 pixels on white, with a white quiet zone of 4 modules, also
//! in dark mode (a scanner needs dark on light).
//!
//! The code is a secret. The matrix and the pixels are not wiped when they drop (`qrcode` and
//! Slint own them); the bridge builds the image once per ticket, and it goes with the sheet.

use qrcode::bits::Bits;
use qrcode::{Color, EcLevel, QrCode, Version};
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

/// The side of one module, in pixels.
pub const MODULE_PX: usize = 8;
/// The light border around the code, in modules.
pub const QUIET_ZONE: usize = 4;

const DARK: Rgba8Pixel = Rgba8Pixel {
    r: 0,
    g: 0,
    b: 0,
    a: 255,
};
const LIGHT: Rgba8Pixel = Rgba8Pixel {
    r: 255,
    g: 255,
    b: 255,
    a: 255,
};

/// The QR code of `code` as an image; an empty image for text that is not alphanumeric or does
/// not fit. Build it on the UI thread: a `slint::Image` is not `Send`.
pub fn encode(code: &str) -> Image {
    match pixels(code) {
        Some(buffer) => Image::from_rgba8(buffer),
        None => Image::default(),
    }
}

/// The pixels of [`encode`]; `None` for text that is not alphanumeric or does not fit.
pub fn pixels(code: &str) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    let qr = matrix(code)?;
    let modules = qr.width();
    let colors = qr.to_colors();
    let side = (modules + 2 * QUIET_ZONE) * MODULE_PX;
    let side_px = u32::try_from(side).ok()?;
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(side_px, side_px);
    for (i, pixel) in buffer.make_mut_slice().iter_mut().enumerate() {
        // The module of this pixel, counted from the inner edge of the quiet zone.
        let x = (i % side / MODULE_PX).checked_sub(QUIET_ZONE);
        let y = (i / side / MODULE_PX).checked_sub(QUIET_ZONE);
        let dark = match (x, y) {
            (Some(x), Some(y)) if x < modules && y < modules => {
                colors[y * modules + x] == Color::Dark
            }
            _ => false,
        };
        *pixel = if dark { DARK } else { LIGHT };
    }
    Some(buffer)
}

/// The characters of the QR alphanumeric mode.
const ALPHANUMERIC: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// `code` in one alphanumeric segment at error correction M, in the smallest version that holds
/// it. `qrcode` does not check the characters of an alphanumeric segment: that is done here.
fn matrix(code: &str) -> Option<QrCode> {
    if !code.bytes().all(|b| ALPHANUMERIC.contains(&b)) {
        return None;
    }
    (1..=40).find_map(|version| {
        let mut bits = Bits::new(Version::Normal(version));
        bits.push_alphanumeric_data(code.as_bytes()).ok()?;
        bits.push_terminator(EcLevel::M).ok()?;
        QrCode::with_bits(bits, EcLevel::M).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An invite code as `Invite::encode` writes it: the prefix, then upper-case base32 with no
    /// padding (here of 400 made-up bytes, about as long as an invite with a few address hints).
    fn invite_like_code() -> String {
        const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let body: String = (0..640u32)
            .map(|i| char::from(BASE32[(i * 7 + i / 5) as usize % 32]))
            .collect();
        format!("P2PASS1:{body}")
    }

    /// `encode` → rqrr reads the pixel buffer back: the same text, error correction M, the
    /// alphanumeric mode, 8 px modules and a quiet zone of 4 modules.
    #[test]
    fn qr_roundtrips_through_rqrr() {
        let code = invite_like_code();
        let buffer = encode(&code).to_rgba8().expect("an RGBA image");
        let (width, height) = (buffer.width() as usize, buffer.height() as usize);
        assert_eq!(width, height, "a square image");
        let pixels = buffer.as_slice();
        let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            pixels[y * width + x].r
        });
        let grids = prepared.detect_grids();
        assert_eq!(grids.len(), 1, "one QR code in the image");
        let (meta, text) = grids[0].decode().expect("the code decodes");
        assert_eq!(text, code);
        // The format bits of M are 00.
        assert_eq!(meta.ecc_level, 0, "error correction M");
        // rqrr does not tell the mode: the version is smaller than byte mode needs.
        let byte_mode = (1..=40)
            .find(|&v| {
                let mut bits = Bits::new(Version::Normal(v));
                bits.push_byte_data(code.as_bytes()).is_ok()
                    && bits.push_terminator(EcLevel::M).is_ok()
            })
            .expect("byte mode fits in some version");
        assert!(
            meta.version.0 < byte_mode as usize,
            "version {} is not below byte mode's {byte_mode}",
            meta.version.0
        );
        let modules = 17 + 4 * meta.version.0;
        assert_eq!(width, (modules + 2 * QUIET_ZONE) * MODULE_PX);
        // The quiet zone is light, the first module of the finder pattern dark.
        let at = |x: usize, y: usize| pixels[y * width + x].r;
        let edge = QUIET_ZONE * MODULE_PX;
        assert_eq!(at(edge - 1, edge - 1), 255);
        assert_eq!(at(edge, edge), 0);
        assert_eq!(at(edge + MODULE_PX - 1, edge + MODULE_PX - 1), 0);
    }

    /// Text outside the alphanumeric set (lower case) gives no image instead of a byte-mode code.
    #[test]
    fn non_alphanumeric_text_gives_no_code() {
        assert!(pixels("p2pass1:abc").is_none());
        assert!(pixels(&invite_like_code()).is_some());
    }
}
