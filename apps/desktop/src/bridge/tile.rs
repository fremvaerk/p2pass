//! The tile of an item (spec C5): the first letter of its title and a palette colour that comes
//! from a hash of the title. A pure function, with no Slint types.

use crate::core_api::Kind;

/// An item's tile (spec C5): its letter and its index into `TilePalette` (0..6).
pub(super) struct Tile {
    pub letter: String,
    pub colour: i32,
}

/// The tile of an item: the first letter or digit of the title, upper case (the kind's letter
/// when the title has none), and a palette colour from a hash of the title.
pub(super) fn tile(title: &str, kind: Kind) -> Tile {
    let letter = title
        .chars()
        .find(|c| c.is_alphanumeric())
        .and_then(|c| c.to_uppercase().next())
        .map_or_else(|| super::kind_letter(kind).to_owned(), String::from);
    Tile {
        letter,
        // `% 6` keeps the value below the palette size, so it fits an `i32`.
        colour: (fnv1a(title.as_bytes()) % 6) as i32,
    }
}

/// FNV-1a, 32 bit: offset 0x811C9DC5, prime 0x01000193, xor then multiply per byte.
fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811C_9DC5_u32, |hash, &b| {
        (hash ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

#[cfg(test)]
mod tests {
    use super::{fnv1a, tile};
    use crate::core_api::Kind;

    #[test]
    fn fnv1a_matches_the_reference_values() {
        assert_eq!(fnv1a(b""), 0x811C_9DC5);
        assert_eq!(fnv1a(b"GitHub"), 0xB22D_D5F2);
    }

    #[test]
    fn the_tile_is_the_title_letter_and_a_hash_colour() {
        let cases = [
            ("GitHub", Kind::Login, "G", 0),
            ("Bank", Kind::Login, "B", 1),
            ("1Password", Kind::Login, "1", 3),
            ("ßtraße", Kind::Secret, "S", 5),
            ("Яндекс", Kind::Identity, "Я", 4),
            // No alphanumeric char: the kind's letter.
            ("🔑", Kind::Login, "L", 1),
            ("", Kind::Secret, "S", 1),
            ("Visa", Kind::Card, "V", 2),
        ];
        for (title, kind, letter, colour) in cases {
            let t = tile(title, kind);
            assert_eq!((t.letter.as_str(), t.colour), (letter, colour), "{title:?}");
        }
    }
}
