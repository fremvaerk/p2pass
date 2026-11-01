//! Password and passphrase generator (SQ14).
//!
//! Every random choice comes from `OsRng`. `gen_range` samples a uniform range by rejection
//! (no modulo bias). A `Chars` password holds at least one character of every selected set.
//! It is built from one character per set plus a fill from the union of the sets, then shuffled
//! with a Fisher–Yates shuffle. The output lives in a `Zeroizing<String>` with its capacity
//! reserved up front, so the buffer never reallocates and leaves no copy of the secret behind.
//!
//! The passphrase word list is the EFF large list (7,776 words, CC BY 3.0 US), see
//! `assets/EFF-WORDLIST-LICENSE`.

use std::sync::OnceLock;

use rand::Rng;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{Error, Result};

const WORDLIST: &str = include_str!("../assets/eff_large_wordlist.txt");

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = br##"!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"##;

const MIN_LENGTH: usize = 4;
const MAX_LENGTH: usize = 128;
const MIN_WORDS: usize = 3;
const MAX_WORDS: usize = 20;

/// What to generate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Random characters from the selected sets.
    Chars {
        length: usize,
        lower: bool,
        upper: bool,
        digits: bool,
        symbols: bool,
    },
    /// Random words from the EFF large list.
    Passphrase {
        words: usize,
        separator: String,
        capitalize: bool,
    },
}

/// Generates a password or passphrase. A bad `length`, `words` or an empty charset selection is
/// `Error::Schema`.
pub fn generate(mode: &Mode) -> Result<Zeroizing<String>> {
    match mode {
        Mode::Chars {
            length,
            lower,
            upper,
            digits,
            symbols,
        } => chars(
            *length,
            &[
                (*lower, LOWER),
                (*upper, UPPER),
                (*digits, DIGITS),
                (*symbols, SYMBOLS),
            ],
        ),
        Mode::Passphrase {
            words,
            separator,
            capitalize,
        } => passphrase(*words, separator, *capitalize),
    }
}

fn chars(length: usize, sets: &[(bool, &[u8])]) -> Result<Zeroizing<String>> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&length) {
        return Err(Error::Schema(format!(
            "password length must be {MIN_LENGTH} to {MAX_LENGTH}"
        )));
    }
    let selected: Vec<&[u8]> = sets
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| *set)
        .collect();
    if selected.is_empty() {
        return Err(Error::Schema("select at least one character set".into()));
    }
    let union: Vec<u8> = selected.concat();

    // The sets are ASCII, so bytes and chars are the same thing here.
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(length));
    for set in &selected {
        buf.push(pick(set));
    }
    while buf.len() < length {
        buf.push(pick(&union));
    }
    shuffle(&mut buf);

    let mut out = Zeroizing::new(String::with_capacity(length));
    out.extend(buf.iter().map(|&b| char::from(b)));
    Ok(out)
}

fn passphrase(words: usize, separator: &str, capitalize: bool) -> Result<Zeroizing<String>> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&words) {
        return Err(Error::Schema(format!(
            "passphrase needs {MIN_WORDS} to {MAX_WORDS} words"
        )));
    }
    let list = word_list();
    // The longest EFF word has 9 letters.
    let capacity = words
        .saturating_mul(9)
        .saturating_add((words - 1).saturating_mul(separator.len()));
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    for i in 0..words {
        if i > 0 {
            out.push_str(separator);
        }
        let word = list[OsRng.gen_range(0..list.len())];
        let mut letters = word.chars();
        match (capitalize, letters.next()) {
            (true, Some(first)) => {
                out.extend(first.to_uppercase());
                out.push_str(letters.as_str());
            }
            _ => out.push_str(word),
        }
    }
    Ok(out)
}

/// The EFF words, split once.
fn word_list() -> &'static [&'static str] {
    static LIST: OnceLock<Vec<&'static str>> = OnceLock::new();
    LIST.get_or_init(|| WORDLIST.lines().collect())
}

fn pick(set: &[u8]) -> u8 {
    set[OsRng.gen_range(0..set.len())]
}

/// Fisher–Yates shuffle driven by `OsRng`.
fn shuffle(items: &mut [u8]) {
    for i in (1..items.len()).rev() {
        items.swap(i, OsRng.gen_range(0..=i));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn chars_mode(length: usize, lower: bool, upper: bool, digits: bool, symbols: bool) -> Mode {
        Mode::Chars {
            length,
            lower,
            upper,
            digits,
            symbols,
        }
    }

    #[test]
    fn generator_length_and_charsets() {
        for run in 0..1000usize {
            let (lower, upper, digits, symbols) =
                (run & 1 != 0, run & 2 != 0, run & 4 != 0, run & 8 != 0);
            if !(lower || upper || digits || symbols) {
                continue;
            }
            let sets = lower as usize + upper as usize + digits as usize + symbols as usize;
            // Length 4 with all four sets is the tightest case; others vary up to 128.
            let length = if sets == 4 && run % 3 == 0 {
                4
            } else {
                4 + run % 125
            };
            let pw = generate(&chars_mode(length, lower, upper, digits, symbols)).unwrap();
            assert_eq!(pw.chars().count(), length);
            assert_eq!(pw.len(), length);
            let has = |set: &[u8]| pw.bytes().any(|b| set.contains(&b));
            assert_eq!(has(LOWER), lower, "lower in {pw:?}");
            assert_eq!(has(UPPER), upper, "upper in {pw:?}");
            assert_eq!(has(DIGITS), digits, "digits in {pw:?}");
            assert_eq!(has(SYMBOLS), symbols, "symbols in {pw:?}");
            let allowed: Vec<u8> = [
                (lower, LOWER),
                (upper, UPPER),
                (digits, DIGITS),
                (symbols, SYMBOLS),
            ]
            .iter()
            .filter(|(on, _)| *on)
            .flat_map(|(_, s)| s.iter().copied())
            .collect();
            assert!(
                pw.bytes().all(|b| allowed.contains(&b)),
                "stray char in {pw:?}"
            );
        }
    }

    #[test]
    fn symbol_set_is_the_specified_one() {
        assert_eq!(SYMBOLS, br##"!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"##.as_slice());
        assert_eq!(SYMBOLS.len(), 32); // all ASCII punctuation, backtick included
    }

    #[test]
    fn generator_rejects_no_charset_and_bad_length() {
        let schema = |m: Mode| matches!(generate(&m), Err(Error::Schema(_)));
        assert!(schema(chars_mode(16, false, false, false, false)));
        assert!(schema(chars_mode(3, true, true, true, true)));
        assert!(schema(chars_mode(0, true, false, false, false)));
        assert!(schema(chars_mode(129, true, false, false, false)));
        assert!(generate(&chars_mode(4, true, false, false, false)).is_ok());
        assert!(generate(&chars_mode(128, true, true, true, true)).is_ok());
        let pass = |words: usize| Mode::Passphrase {
            words,
            separator: "-".into(),
            capitalize: false,
        };
        assert!(schema(pass(2)));
        assert!(schema(pass(21)));
        assert!(generate(&pass(3)).is_ok());
        assert!(generate(&pass(20)).is_ok());
    }

    /// True if `text` is exactly `n` list words joined by "-" (some EFF words contain "-").
    fn is_words_joined(text: &str, n: usize, list: &HashSet<&str>) -> bool {
        if n == 1 {
            return list.contains(text);
        }
        list.iter().any(|w| {
            text.strip_prefix(w)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|rest| is_words_joined(rest, n - 1, list))
        })
    }

    #[test]
    fn passphrase_words_from_list() {
        let list: HashSet<&str> = word_list().iter().copied().collect();
        for _ in 0..50 {
            let p = generate(&Mode::Passphrase {
                words: 6,
                separator: "-".into(),
                capitalize: false,
            })
            .unwrap();
            assert!(is_words_joined(&p, 6, &list), "{p:?}");
        }
    }

    #[test]
    fn passphrase_capitalizes_each_word() {
        let p = generate(&Mode::Passphrase {
            words: 5,
            separator: " ".into(),
            capitalize: true,
        })
        .unwrap();
        let words: Vec<&str> = p.split(' ').collect();
        assert_eq!(words.len(), 5);
        for w in words {
            assert!(w.chars().next().unwrap().is_uppercase(), "{w}");
            assert!(list_contains(&w.to_lowercase()), "{w}");
        }
    }

    fn list_contains(word: &str) -> bool {
        word_list().contains(&word)
    }

    #[test]
    fn wordlist_has_7776_unique_words() {
        let words = word_list();
        assert_eq!(words.len(), 7776);
        assert_eq!(words.iter().collect::<HashSet<_>>().len(), 7776);
        assert!(
            words
                .iter()
                .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
    }

    #[test]
    fn character_choice_has_no_obvious_bias() {
        // 62-char union does not divide 2^8; a modulo bias would still be small, so this only
        // guards against a broken sampler: every symbol must appear in a large sample.
        let mut seen = HashSet::new();
        for _ in 0..200 {
            let pw = generate(&chars_mode(128, true, true, true, false)).unwrap();
            seen.extend(pw.bytes());
        }
        assert_eq!(seen.len(), 62);
    }
}
