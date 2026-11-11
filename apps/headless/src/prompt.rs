//! Secret input and output. Passwords and invite codes go only through the controlling terminal
//! (or, under `test-seams`, stdin and stdout).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

use anyhow::{Context, bail};
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};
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

    /// One line without the line end. Reads byte by byte: no buffer keeps a secret behind.
    fn read_line(&self) -> anyhow::Result<Zeroizing<String>> {
        let mut tty = &self.tty;
        let mut bytes = Zeroizing::new(Vec::new());
        let mut byte = [0u8; 1];
        loop {
            match tty.read(&mut byte).context("read from the terminal")? {
                0 => {
                    if bytes.is_empty() {
                        bail!("the terminal closed before an answer");
                    }
                    break;
                }
                _ if byte[0] == b'\n' => break,
                _ => bytes.push(byte[0]),
            }
        }
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
        let text = std::str::from_utf8(&bytes).context("the answer is not UTF-8")?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

/// Restores the terminal modes when it drops.
struct EchoGuard<'a> {
    tty: &'a File,
    saved: Termios,
}

impl Drop for EchoGuard<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.tty, OptionalActions::Flush, &self.saved);
    }
}

impl Prompt for TtyPrompt {
    fn secret(&mut self, label: &str) -> anyhow::Result<Zeroizing<String>> {
        let saved = tcgetattr(&self.tty).context("read the terminal modes")?;
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        // Keep ECHONL off so the line end is not echoed; the prompt prints its own.
        write!(self.tty, "{label}")?;
        self.tty.flush()?;
        let answer = {
            let _guard = EchoGuard {
                tty: &self.tty,
                saved,
            };
            tcsetattr(&self.tty, OptionalActions::Flush, &quiet)
                .context("turn the terminal echo off")?;
            self.read_line()
        };
        writeln!(self.tty)?;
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
