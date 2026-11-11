//! The binary as a child process.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_p2pass-headless"))
}

#[test]
fn usage_errors_exit_2() {
    let id = "ab".repeat(32);
    for args in [
        vec!["frobnicate"],
        vec![],
        vec!["allow-relay", "nothex", "on"],
        vec!["allow-relay", &id, "maybe"],
        vec!["--relay", "maybe", "run"],
        vec!["--dir"],
    ] {
        let out = bin().args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.starts_with("p2pass-headless: "), "{err}");
    }
}

// Review Focus 4, through `main`: one line on stderr, exit 1, nothing created.
#[cfg(feature = "test-seams")]
#[test]
fn commands_before_init_exit_1_with_the_init_hint() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let id = "ab".repeat(32);
    let want = format!(
        "p2pass-headless: no device in {}; run `p2pass-headless init` first\n",
        tmp.path().display()
    );
    // `join` and `invite` refuse before they open the terminal (ruling R4).
    for args in [
        vec!["run"],
        vec!["status"],
        vec!["allow-relay", &id, "on"],
        vec!["join"],
        vec!["invite"],
    ] {
        let out = bin()
            .arg("--dir")
            .arg(tmp.path())
            .args(["--loopback", "--relay", "disabled", "--mdns", "off"])
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), want, "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

#[cfg(feature = "test-seams")]
mod init_child {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    use p2pass_core::{Core, LockState};

    use super::*;

    fn dir() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        tmp
    }

    fn run_init(dir: &std::path::Path, stdin: &str) -> std::process::Output {
        let mut child = bin()
            .args(["--dir"])
            .arg(dir)
            .args(["--prompts-from-stdin", "init", "--name", "node"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    // The binary crate has no lib: build the same config by hand.
    fn open(dir: &std::path::Path) -> Core {
        use p2pass_core::keystore::KeyStore;
        use p2pass_core::{Clock, CoreConfig, KdfParams};
        Core::open(CoreConfig {
            db_path: dir.join("p2pass.db"),
            keystore: KeyStore::file(dir.join("keys")).unwrap(),
            kdf: KdfParams::DESKTOP,
            clock: Clock::System,
            device_name: "check".into(),
        })
        .unwrap()
    }

    #[test]
    fn init_prints_the_device_line_with_the_peer_id() {
        let tmp = dir();
        let out = run_init(tmp.path(), "pw-one\npw-one\n");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let core = open(tmp.path());
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(stdout, format!("device {}\n", core.peer_id().to_hex()));
        assert!(!stdout.contains("pw-one"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("pw-one"));
    }

    #[test]
    fn a_refused_init_keeps_the_first_device_and_password() {
        let tmp = dir();
        let first = run_init(tmp.path(), "pw-one\npw-one\n");
        let first_line = String::from_utf8(first.stdout).unwrap();
        let out = run_init(tmp.path(), "pw-two\npw-two\n");
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("already has a device"));
        let core = open(tmp.path());
        assert_eq!(core.lock_state(), LockState::Locked);
        assert!(core.unlock("pw-two").is_err());
        core.unlock("pw-one").unwrap();
        assert_eq!(first_line, format!("device {}\n", core.peer_id().to_hex()));
    }
}
