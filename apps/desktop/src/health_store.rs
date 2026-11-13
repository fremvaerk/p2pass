//! The Mac's `health.json` (sync details design §6): the saved sync times of every (vault, other
//! device), so that a restart of the app does not forget when the last sync was. The logic and
//! the JSON form are the core's (`HealthFloors`); this module only reads and writes the file,
//! with the rules of the node's own file (`apps/headless/src/paths.rs`): mode 0600, a temp file
//! in the same directory and a rename, no symlink followed, at most 1 MiB read. The file holds
//! vault ids, device ids and times, no secret.

use std::fs::{File, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::core_api::HealthFloors;

/// The largest `health.json` that is read.
const FILE_LIMIT: u64 = 1 << 20;

/// Reads `path`. A missing file is no floors. A symlink, a file that is not a regular file of
/// the running user, a file over 1 MiB, or bad JSON is an error. A time later than `now` plus
/// `AHEAD_LIMIT_MS` is left out (`HealthFloors::from_json`).
pub fn load(path: &Path, now: u64) -> Result<HealthFloors, String> {
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let Some(bytes) = read_private(path).map_err(|e| fail(&e))? else {
        return Ok(HealthFloors::default());
    };
    HealthFloors::from_json(&bytes, now).map_err(|e| fail(&e))
}

/// Writes the floors to `path` (mode 0600) through a temp file in the same directory and a
/// rename, so a crash leaves the old file or the new one; the rename replaces a symlink at
/// `path` and never follows it. On success the floors are marked saved; a failed save leaves
/// them unsaved, so the next save tries again.
pub fn save(floors: &mut HealthFloors, path: &Path) -> Result<(), String> {
    write(path, &floors.to_json())?;
    floors.mark_saved();
    Ok(())
}

/// Writes `bytes` (a snapshot of `HealthFloors::to_json`) to `path` as [`save`] does, without
/// the floors: the controller writes outside the lock of its floors (review I1).
pub fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_private(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// The bytes of `path`, `None` when it is missing. A copy of `read_private` in
/// `apps/headless/src/paths.rs` (ruling R5: each app keeps its file I/O): a hardening fix of one
/// belongs in both. The open does not follow a symlink
/// (`O_NOFOLLOW`) and does not block on a FIFO (`O_NONBLOCK`); the opened file must be a
/// regular file of the running user, of at most `FILE_LIMIT` bytes.
fn read_private(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    // SAFETY: `geteuid` takes no argument and cannot fail.
    if meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other("not owned by the running user"));
    }
    let mut bytes = Vec::new();
    file.take(FILE_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > FILE_LIMIT {
        return Err(io::Error::other(format!("larger than {FILE_LIMIT} bytes")));
    }
    Ok(Some(bytes))
}

/// Writes `bytes` to `path` with mode 0600: a new temp file in the same directory (created
/// exclusively, so it never follows a symlink), `sync_all`, a rename onto `path`, then a sync of
/// the directory. On an error before the rename the temp file is removed and `path` is
/// unchanged. A copy of `write_private` in `apps/headless/src/paths.rs` (ruling R5): a hardening
/// fix of one belongs in both.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("no file name"))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let temp = dir.join(format!(
        ".{}.{:016x}.tmp",
        name.to_string_lossy(),
        std::hash::RandomState::new().hash_one(std::process::id())
    ));
    let write = || -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        // The umask may have masked the mode.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    // The rename is durable once the directory is synced.
    File::open(dir).and_then(|d| d.sync_all())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::core_api::{HealthFloors, MemberHealth, PeerId, SyncStatus, VaultHealth, VaultId};

    /// A wall time far from the small test times.
    const NOW: u64 = 1_000_000_000_000;

    fn floors_with(vault: VaultId, peer: PeerId, received: u64, had: u64) -> HealthFloors {
        let mut floors = HealthFloors::default();
        floors.merge(
            &[VaultHealth {
                vault,
                status: SyncStatus::NoPeers,
                forked: vec![],
                members: vec![MemberHealth {
                    peer,
                    name: None,
                    received_all_at: Some(received),
                    peer_had_all_at: Some(had),
                    last_vector: None,
                }],
            }],
            NOW,
        );
        floors
    }

    #[test]
    fn missing_file_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let floors = load(&tmp.path().join("health.json"), NOW).unwrap();
        assert_eq!(floors, HealthFloors::default());
    }

    #[test]
    fn save_then_load_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let (v, a) = (VaultId([1; 32]), PeerId([3; 32]));
        let mut floors = floors_with(v, a, 100, 90);
        assert!(floors.is_unsaved());
        save(&mut floors, &path).unwrap();
        assert!(!floors.is_unsaved(), "a save marks the floors saved");
        let loaded = load(&path, NOW).unwrap();
        assert_eq!(loaded, floors);
        assert_eq!(loaded.get(v, a).received_all_at, Some(100));
        assert_eq!(loaded.get(v, a).peer_had_all_at, Some(90));
        // A second save replaces the file.
        let mut more = floors_with(v, a, 200, 190);
        save(&mut more, &path).unwrap();
        assert_eq!(
            load(&path, NOW).unwrap().get(v, a).received_all_at,
            Some(200)
        );
    }

    #[test]
    fn file_mode_is_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let mut floors = floors_with(VaultId([1; 32]), PeerId([3; 32]), 1, 1);
        save(&mut floors, &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No temp file is left behind.
        let names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["health.json"]);
    }

    /// A symlink is not followed: the load refuses it, and a save replaces the link, not its
    /// target.
    #[test]
    fn a_symlink_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        let mut floors = floors_with(VaultId([1; 32]), PeerId([3; 32]), 5, 5);
        save(&mut floors, &target).unwrap();
        let link = tmp.path().join("health.json");
        symlink(&target, &link).unwrap();
        assert!(load(&link, NOW).is_err());
        let before = std::fs::read(&target).unwrap();
        let mut other = floors_with(VaultId([2; 32]), PeerId([3; 32]), 7, 7);
        save(&mut other, &link).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), before, "the target stays");
        assert!(!std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(load(&link, NOW).unwrap(), other);
    }

    #[test]
    fn a_file_over_the_limit_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        // Valid JSON, padded with white space to one byte over 1 MiB.
        let mut bytes = br#"{"floors":[]}"#.to_vec();
        bytes.resize((1 << 20) + 1, b' ');
        std::fs::write(&path, &bytes).unwrap();
        assert!(load(&path, NOW).is_err());
        // At the limit it loads.
        bytes.truncate(1 << 20);
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(load(&path, NOW).unwrap(), HealthFloors::default());
    }

    #[test]
    fn bad_json_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(load(&path, NOW).is_err());
    }
}
