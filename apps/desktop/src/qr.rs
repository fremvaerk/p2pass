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
//!
//! Task 10: [`decode`] reads an invite code back out of a camera frame (rqrr), for the join
//! sheet's "Scan QR".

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

/// The start of every invite code (`Invite::encode`).
const INVITE_PREFIX: &str = "P2PASS1:";

/// Task 10: the invite code in a gray camera frame (the luma of a camera image): the text of the
/// first QR code in it that starts with "P2PASS1:". A QR code with other text is ignored; `None`
/// when the frame has no invite code. The code is a secret (R111): the caller puts it into a
/// `Zeroizing` string at once. rqrr's own buffers of the decode are not wiped.
///
/// rqrr does not find every code in every frame: a code rotated by a few degrees decodes in
/// about two of three frames (the module size and the pixel grid decide). The scanner decodes
/// about 10 frames a second, so a code held in front of the camera is found within a second.
pub fn decode(frame: &image::GrayImage) -> Option<String> {
    let (width, height) = (frame.width() as usize, frame.height() as usize);
    let luma = frame.as_raw();
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
    prepared.detect_grids().into_iter().find_map(|grid| {
        let (_, text) = grid.decode().ok()?;
        text.starts_with(INVITE_PREFIX).then_some(text)
    })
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

    /// `code`'s QR code (`encode`) as a camera sees it: in a 1280 × 720 gray frame, at about
    /// `module_px` frame pixels a module, rotated by `degrees` around the frame's centre, dark
    /// modules grey on a grey-white paper, over a background of grey shades, with noise. Inverse
    /// mapping, nearest neighbour; the noise is a fixed LCG, so the frame is the same on each run.
    fn photo_like_frame(code: &str, module_px: f32, degrees: f32) -> image::GrayImage {
        let qr = encode(code).to_rgba8().expect("an RGBA image");
        let side = qr.width() as usize;
        let pixels = qr.as_slice();
        // Frame pixels per pixel of the QR image.
        let scale = module_px / MODULE_PX as f32;
        let (sin, cos) = degrees.to_radians().sin_cos();
        let mut seed: u32 = 0x2545_F491;
        image::GrayImage::from_fn(1280, 720, |x, y| {
            let (dx, dy) = (x as f32 - 640.0, y as f32 - 360.0);
            let u = (cos * dx + sin * dy) / scale + side as f32 / 2.0;
            let v = (-sin * dx + cos * dy) / scale + side as f32 / 2.0;
            let inside = (0.0..side as f32).contains(&u) && (0.0..side as f32).contains(&v);
            let base: i32 = if inside {
                if pixels[v as usize * side + u as usize].r < 128 {
                    70
                } else {
                    185
                }
            } else {
                // A room behind the code: shades of grey from left to right.
                90 + (x / 16) as i32
            };
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let noise = (seed >> 24) as i32 % 33 - 16;
            image::Luma([(base + noise).clamp(0, 255) as u8])
        })
    }

    /// Every text that rqrr reads in `frame`, invite or not: a `None` of `decode` then means a
    /// refused payload, not a code that was not found.
    fn every_text(frame: &image::GrayImage) -> Vec<String> {
        let width = frame.width() as usize;
        let luma = frame.as_raw();
        rqrr::PreparedImage::prepare_from_greyscale(width, frame.height() as usize, |x, y| {
            luma[y * width + x]
        })
        .detect_grids()
        .into_iter()
        .filter_map(|grid| grid.decode().ok().map(|(_, text)| text))
        .collect()
    }

    /// Task 10 (Step 1 of the brief): an invite code in a photo-like frame, at 5 frame pixels a
    /// module (the 8 px modules scaled by 5/8) and rotated 7°, decodes to the code; a QR code with
    /// another payload in the same kind of frame gives nothing. (rqrr is sensitive to the exact
    /// geometry: at 7° it misses some module sizes, 4.5 px among them; see `decode`.)
    #[test]
    fn decode_finds_code_in_photo_like_frame() {
        let code = invite_like_code();
        let frame = photo_like_frame(&code, 5.0, 7.0);
        assert_eq!(decode(&frame).as_deref(), Some(code.as_str()));
        let other = photo_like_frame("HTTPS://EXAMPLE.COM/JOIN", 5.0, 7.0);
        assert_eq!(every_text(&other), ["HTTPS://EXAMPLE.COM/JOIN"]);
        assert_eq!(decode(&other), None);
    }

    /// Only text that starts with "P2PASS1:" counts: not one that has it later, and not a frame
    /// with no code at all.
    #[test]
    fn decode_needs_the_prefix_at_the_start() {
        let late = photo_like_frame("HTTPS://EXAMPLE.COM/P2PASS1:ABC", 5.0, 7.0);
        assert_eq!(every_text(&late), ["HTTPS://EXAMPLE.COM/P2PASS1:ABC"]);
        assert_eq!(decode(&late), None);
        let blank = image::GrayImage::from_pixel(1280, 720, image::Luma([128]));
        assert_eq!(decode(&blank), None);
    }

    /// Text outside the alphanumeric set (lower case) gives no image instead of a byte-mode code.
    #[test]
    fn non_alphanumeric_text_gives_no_code() {
        assert!(pixels("p2pass1:abc").is_none());
        assert!(pixels(&invite_like_code()).is_some());
    }
}
