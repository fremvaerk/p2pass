//! Secret input and output. Passwords and invite codes go only through the controlling terminal
//! (or, under `test-seams`, stdin and stdout).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

use anyhow::{Context, bail};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use zeroize::Zeroizing;

pub trait Prompt {
    /// A line with echo off.
    fn secret(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>>;
    fn line(&mut self, label: &str) -> anyhow::Result<String>;
    /// "y" or "yes" (any case) is true, anything else false.
    fn yes_no(&mut self, question: &str) -> anyhow::Result<bool>;
    /// Shows an invite code.
    fn show_secret(&mut self, text: &str) -> anyhow::Result<()>;
    fn say(&mut self, text: &str) -> anyhow::Result<()>;
}

fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// The longest answer in bytes. The buffer has this capacity from the start, so it never
/// reallocates and never leaves an unzeroized copy behind.
const LINE_LIMIT: usize = 1024;

/// Reads one answer byte by byte (no buffer keeps a secret behind). `0x03` (Ctrl-C, which arrives
/// as a byte while `ISIG` is off) cancels, and so does Ctrl-D at an empty line. `0x7f` and `0x08` delete the last character. `\n` or
/// `\r` ends the line.
fn read_answer<R: Read>(input: &mut R) -> anyhow::Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(LINE_LIMIT));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        if input.read(&mut *byte).context("read from the terminal")? == 0 {
            if bytes.is_empty() {
                bail!("the terminal closed before an answer");
            }
            break;
        }
        match byte[0] {
            b'\n' | b'\r' => break,
            0x03 => bail!("cancelled"),
            // Ctrl-D: the end of input at an empty line, nothing otherwise.
            0x04 if bytes.is_empty() => bail!("cancelled"),
            0x04 => {}
            // Ctrl-U: clear the line, and zeroize what it removes.
            0x15 => {
                bytes.fill(0);
                bytes.clear();
            }
            0x7f | 0x08 => {
                // Remove one whole UTF-8 character.
                while let Some(last) = bytes.pop() {
                    if last & 0xC0 != 0x80 {
                        break;
                    }
                }
            }
            // No other control byte enters an answer.
            0x00..=0x1f => {}
            b => {
                if bytes.len() == LINE_LIMIT {
                    bail!("input too long");
                }
                bytes.push(b);
            }
        }
    }
    let text = std::str::from_utf8(&bytes).context("the answer is not UTF-8")?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// The controlling terminal, `/dev/tty`.
pub struct TtyPrompt {
    tty: File,
}

impl TtyPrompt {
    pub fn open() -> anyhow::Result<TtyPrompt> {
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| anyhow::anyhow!("this command needs a terminal"))?;
        Ok(TtyPrompt { tty })
    }

    fn read_line(&self) -> anyhow::Result<Zeroizing<String>> {
        read_answer(&mut &self.tty)
    }
}

/// Restores the terminal modes: by `restore` (the result is reported) or, at the latest, when it
/// drops.
struct EchoGuard<'a> {
    tty: &'a File,
    saved: Termios,
    restored: bool,
}

impl EchoGuard<'_> {
    /// Tries twice, then reports the error.
    fn restore(&mut self) -> anyhow::Result<()> {
        if self.restored {
            return Ok(());
        }
        let mut result = tcsetattr(self.tty, OptionalActions::Flush, &self.saved);
        if result.is_err() {
            result = tcsetattr(self.tty, OptionalActions::Flush, &self.saved);
        }
        result.context("restore the terminal modes")?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for EchoGuard<'_> {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

impl Prompt for TtyPrompt {
    // Known limit: SIGTERM or SIGHUP from another process while the echo is off ends the process
    // without a restore. Ctrl-C does not: `ISIG` is off, so it arrives as the byte 0x03.
    fn secret(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>> {
        let saved = tcgetattr(&self.tty).context("read the terminal modes")?;
        let mut quiet = saved.clone();
        quiet
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
        quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
        write!(self.tty, "{label}")?;
        self.tty.flush()?;
        let mut guard = EchoGuard {
            tty: &self.tty,
            saved,
            restored: false,
        };
        tcsetattr(&self.tty, OptionalActions::Flush, &quiet)
            .context("turn the terminal echo off")?;
        let answer = self.read_line();
        let restored = guard.restore();
        writeln!(&self.tty)?;
        restored?;
        answer
    }

    fn line(&mut self, label: &str) -> anyhow::Result<String> {
        write!(self.tty, "{label}")?;
        self.tty.flush()?;
        Ok(self.read_line()?.to_string())
    }

    fn yes_no(&mut self, question: &str) -> anyhow::Result<bool> {
        Ok(is_yes(&self.line(question)?))
    }

    fn show_secret(&mut self, text: &str) -> anyhow::Result<()> {
        writeln!(self.tty, "{text}")?;
        Ok(())
    }

    fn say(&mut self, text: &str) -> anyhow::Result<()> {
        writeln!(self.tty, "{text}")?;
        Ok(())
    }
}

/// Prompts from stdin, for the child-process tests. `show_secret` writes `secret <text>` to stdout.
#[cfg(feature = "test-seams")]
pub struct StdioPrompt;

#[cfg(feature = "test-seams")]
impl StdioPrompt {
    fn read_line(&mut self) -> anyhow::Result<String> {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            bail!("stdin closed before an answer");
        }
        Ok(line.trim_end_matches(['\n', '\r']).to_owned())
    }
}

#[cfg(feature = "test-seams")]
impl Prompt for StdioPrompt {
    fn secret(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>> {
        eprint!("{label}");
        Ok(Zeroizing::new(self.read_line()?))
    }

    fn line(&mut self, label: &str) -> anyhow::Result<String> {
        eprint!("{label}");
        self.read_line()
    }

    fn yes_no(&mut self, question: &str) -> anyhow::Result<bool> {
        Ok(is_yes(&self.line(question)?))
    }

    fn show_secret(&mut self, text: &str) -> anyhow::Result<()> {
        println!("secret {text}");
        Ok(())
    }

    fn say(&mut self, text: &str) -> anyhow::Result<()> {
        eprintln!("{text}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yes_answers() {
        assert!(is_yes("y"));
        assert!(is_yes(" YES\n"));
        assert!(!is_yes(""));
        assert!(!is_yes("no"));
    }

    fn answer(input: &[u8]) -> anyhow::Result<Zeroizing<String>> {
        read_answer(&mut &input[..])
    }

    #[test]
    fn enter_ends_the_line() {
        assert_eq!(*answer(b"secret\nrest").unwrap(), "secret");
        assert_eq!(*answer(b"secret\r").unwrap(), "secret");
        assert_eq!(*answer(b"last").unwrap(), "last");
    }

    #[test]
    fn ctrl_c_cancels() {
        let err = answer(b"abc\x03def\n").unwrap_err();
        assert_eq!(err.to_string(), "cancelled");
    }

    #[test]
    fn backspace_deletes_a_whole_character() {
        assert_eq!(*answer(b"abx\x7fc\n").unwrap(), "abc");
        assert_eq!(*answer("a\u{e9}\x7fb\n".as_bytes()).unwrap(), "ab");
        assert_eq!(*answer(b"\x7f\x08a\n").unwrap(), "a");
    }

    #[test]
    fn ctrl_d_on_an_empty_line_cancels_and_is_ignored_otherwise() {
        assert_eq!(answer(b"\x04").unwrap_err().to_string(), "cancelled");
        assert_eq!(*answer(b"ab\x04c\n").unwrap(), "abc");
    }

    #[test]
    fn ctrl_u_clears_the_line_and_other_control_bytes_are_ignored() {
        assert_eq!(*answer(b"abc\x15xy\n").unwrap(), "xy");
        assert_eq!(*answer(b"a\x01\x09\x1bb\n").unwrap(), "ab");
    }

    #[test]
    fn a_line_over_the_limit_is_refused() {
        let mut long = vec![b'a'; LINE_LIMIT + 1];
        long.push(b'\n');
        assert_eq!(answer(&long).unwrap_err().to_string(), "input too long");
        let mut fits = vec![b'a'; LINE_LIMIT];
        fits.push(b'\n');
        assert_eq!(answer(&fits).unwrap().len(), LINE_LIMIT);
    }

    #[test]
    fn a_closed_input_before_an_answer_is_an_error() {
        assert!(answer(b"").is_err());
    }

    #[test]
    fn tty_prompt_open_fails_without_a_terminal() {
        if OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
        {
            eprintln!("skipped: this test has a controlling terminal");
            return;
        }
        let err = TtyPrompt::open().err().expect("no terminal");
        assert_eq!(err.to_string(), "this command needs a terminal");
    }
}
