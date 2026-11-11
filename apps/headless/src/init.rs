//! `p2pass-headless init`: creates the device and sets the master password.

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use anyhow::{Context, bail};
use p2pass_core::{Core, LockState, PeerId};

use crate::paths::{Paths, core_config, lock_node, save_device_name};
use crate::prompt::Prompt;

/// Creates `DIR` with mode 0700 when it is missing. The mode is set after the create, so the
/// umask cannot change it. An existing `DIR` is left as it is; `KeyStore::file` checks it.
fn ensure_dir(paths: &Paths) -> anyhow::Result<()> {
    if paths.dir.exists() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&paths.dir)
        .with_context(|| format!("create {}", paths.dir.display()))?;
    std::fs::set_permissions(&paths.dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("set the mode of {}", paths.dir.display()))
}

/// `p2pass backup (<hostname>)`.
pub fn default_name() -> String {
    let uname = rustix::system::uname();
    format!("p2pass backup ({})", uname.nodename().to_string_lossy())
}

pub fn init(
    paths: &Paths,
    name: Option<String>,
    prompt: &mut dyn Prompt,
) -> anyhow::Result<PeerId> {
    ensure_dir(paths)?;
    let _lock = lock_node(paths)?;
    let name = name.unwrap_or_else(default_name);
    let core = Core::open(core_config(paths, name.clone())?)?;
    if core.lock_state() != LockState::NeedsSetup {
        bail!("{} already has a device", paths.dir.display());
    }
    let password = prompt.secret("Master password: ")?;
    let again = prompt.secret("Repeat: ")?;
    if *password != *again {
        bail!("the two passwords differ");
    }
    if password.is_empty() {
        bail!("the master password is empty");
    }
    core.setup(&password)?;
    // The core does not store its own name; `run` reads it from here (ruling R12).
    save_device_name(paths, &name).with_context(|| {
        format!(
            "the device is set up, but its name was not kept; `run` will use the default name {:?}",
            default_name()
        )
    })?;
    let id = core.peer_id();
    println!("device {}", id.to_hex());
    Ok(id)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use zeroize::Zeroizing;

    use super::*;

    struct Scripted(VecDeque<&'static str>);

    impl Prompt for Scripted {
        fn secret(&mut self, _: &str) -> anyhow::Result<Zeroizing<String>> {
            Ok(Zeroizing::new(self.0.pop_front().unwrap().to_owned()))
        }
        fn line(&mut self, _: &str) -> anyhow::Result<String> {
            Ok(self.0.pop_front().unwrap().to_owned())
        }
        fn yes_no(&mut self, _: &str) -> anyhow::Result<bool> {
            Ok(false)
        }
        fn show_secret(&mut self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn say(&mut self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn scripted(a: &'static str, b: &'static str) -> Scripted {
        Scripted(VecDeque::from([a, b]))
    }

    fn temp_paths() -> (tempfile::TempDir, Paths) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths {
            dir: tmp.path().to_path_buf(),
        };
        (tmp, paths)
    }

    #[test]
    fn init_creates_a_device_and_prints_its_id() {
        let (_tmp, paths) = temp_paths();
        let id = init(&paths, Some("node".into()), &mut scripted("pw-1", "pw-1")).unwrap();
        assert!(paths.db().exists());
        let core = Core::open(core_config(&paths, "node".into()).unwrap()).unwrap();
        assert_eq!(core.lock_state(), LockState::Locked);
        assert_eq!(core.peer_id(), id);
    }

    #[test]
    fn init_keeps_the_device_name_for_run() {
        let (_tmp, paths) = temp_paths();
        init(&paths, Some("node".into()), &mut scripted("pw-1", "pw-1")).unwrap();
        assert_eq!(
            crate::paths::load_device_name(&paths).unwrap().as_deref(),
            Some("node")
        );
        let (_tmp, paths) = temp_paths();
        init(&paths, None, &mut scripted("pw-1", "pw-1")).unwrap();
        assert_eq!(
            crate::paths::load_device_name(&paths).unwrap(),
            Some(default_name())
        );
    }

    #[test]
    fn init_says_run_uses_the_default_name_when_the_name_is_not_kept() {
        let (_tmp, paths) = temp_paths();
        // A directory in the way makes the rename of the name file fail after the setup.
        std::fs::create_dir(paths.device_name()).unwrap();
        let err = init(&paths, Some("node".into()), &mut scripted("pw-1", "pw-1")).unwrap_err();
        let text = format!("{err:#}");
        assert!(
            text.contains(&format!(
                "`run` will use the default name {:?}",
                default_name()
            )),
            "{text}"
        );
        // The device itself is set up.
        let core = Core::open(core_config(&paths, "x".into()).unwrap()).unwrap();
        assert_eq!(core.lock_state(), LockState::Locked);
    }

    #[test]
    fn init_creates_a_missing_dir_with_mode_0700() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths {
            dir: tmp.path().join("data"),
        };
        init(&paths, None, &mut scripted("pw-1", "pw-1")).unwrap();
        let mode = std::fs::metadata(&paths.dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn init_refuses_a_dir_with_a_wrong_mode_and_creates_no_file() {
        let (tmp, paths) = temp_paths();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(init(&paths, None, &mut scripted("pw-1", "pw-1")).is_err());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn init_refuses_a_password_mismatch() {
        let (_tmp, paths) = temp_paths();
        let err = init(&paths, None, &mut scripted("pw-1", "pw-2")).unwrap_err();
        assert!(err.to_string().contains("differ"), "{err}");
        let core = Core::open(core_config(&paths, "x".into()).unwrap()).unwrap();
        assert_eq!(core.lock_state(), LockState::NeedsSetup);
    }

    #[test]
    fn init_refuses_a_dir_that_has_a_device() {
        let (_tmp, paths) = temp_paths();
        let first = init(&paths, None, &mut scripted("pw-1", "pw-1")).unwrap();
        let err = init(&paths, None, &mut scripted("pw-2", "pw-2")).unwrap_err();
        assert!(err.to_string().contains("already has a device"), "{err}");
        let core = Core::open(core_config(&paths, "x".into()).unwrap()).unwrap();
        assert_eq!(core.lock_state(), LockState::Locked);
        assert!(core.unlock("pw-2").is_err());
        core.unlock("pw-1").unwrap();
        assert_eq!(core.peer_id(), first);
    }

    #[test]
    fn init_refuses_while_another_process_holds_the_lock() {
        let (_tmp, paths) = temp_paths();
        // A second open file description on the same file conflicts like a second process.
        let _held = lock_node(&paths).unwrap();
        let err = init(&paths, None, &mut scripted("pw-1", "pw-1")).unwrap_err();
        assert!(
            err.to_string().contains("is held by another process"),
            "{err}"
        );
        assert!(!paths.db().exists());
    }
}
