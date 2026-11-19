//! The native messaging host manifest of Chrome (design 2026-11-19 §4.1): Chrome finds the host
//! `p2pass-native-host` through `dk.fremvaerk.p2pass.json` in
//! `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/`. The app writes it at each
//! start ([`write_if_needed`], on the blocking pool), only from its `.app` bundle with the host
//! next to it (designer's call: a `cargo run` build must not point Chrome at a `target/` path),
//! only when Chrome's directory exists, and only when the content differs.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// The id of the p2pass extension: Chrome's id of the `key` in
/// `apps/extension/src/manifest.json` (the native host has the same constant; each has a test).
pub const EXTENSION_ID: &str = "ipogbahaohkgnnafjleojnlmaedbnlbe";
/// The name of the native messaging host (the manifest's `name` and file name).
pub const HOST_NAME: &str = "dk.fremvaerk.p2pass";
/// The app's executable and the host, in `p2pass.app/Contents/MacOS/`.
const APP_BINARY: &str = "p2pass-desktop";
const HOST_BINARY: &str = "p2pass-native-host";
/// Under the home directory.
const CHROME_DIR: &str = "Library/Application Support/Google/Chrome";

/// The manifest, its keys in this order.
#[derive(Serialize)]
struct Manifest<'a> {
    name: &'static str,
    description: &'static str,
    path: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    allowed_origins: [String; 1],
}

/// Writes `<home>/Library/Application Support/Google/Chrome/NativeMessagingHosts/
/// dk.fremvaerk.p2pass.json`, which points Chrome at the host next to `exe`, and makes
/// `NativeMessagingHosts` if it is missing. Only when `exe` is the absolute path
/// `…/<name>.app/Contents/MacOS/p2pass-desktop`, the file `p2pass-native-host` is next to it,
/// Chrome's directory exists, and the file does not hold this content already. True when it
/// wrote.
pub fn write_if_needed(exe: &Path, home: &Path) -> io::Result<bool> {
    let Some(host) = host_next_to(exe) else {
        return Ok(false);
    };
    if !host.is_file() {
        return Ok(false);
    }
    let chrome = home.join(CHROME_DIR);
    if !chrome.is_dir() {
        return Ok(false);
    }
    let content = manifest(&host)?;
    let dir = chrome.join("NativeMessagingHosts");
    let file = dir.join(format!("{HOST_NAME}.json"));
    match fs::read(&file) {
        Ok(old) if old == content.as_bytes() => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::create_dir_all(&dir)?;
    fs::write(&file, content)?;
    Ok(true)
}

/// The host's path when `exe` is the absolute path `…/<name>.app/Contents/MacOS/p2pass-desktop`
/// (`<name>` not empty).
fn host_next_to(exe: &Path) -> Option<PathBuf> {
    if !exe.is_absolute() || exe.file_name()? != APP_BINARY {
        return None;
    }
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let bundle = contents.parent()?.file_name()?.to_str()?;
    let in_bundle = macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && bundle
            .strip_suffix(".app")
            .is_some_and(|name| !name.is_empty());
    in_bundle.then(|| macos.join(HOST_BINARY))
}

/// The manifest's JSON for the host at `host`, with a final new line.
fn manifest(host: &Path) -> io::Result<String> {
    let path = host
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the host path is not UTF-8"))?;
    let manifest = Manifest {
        name: HOST_NAME,
        description: "p2pass",
        path,
        kind: "stdio",
        allowed_origins: [format!("chrome-extension://{EXTENSION_ID}/")],
    };
    let mut json = serde_json::to_string(&manifest).map_err(io::Error::other)?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    use super::{EXTENSION_ID, write_if_needed};

    /// `<home>/Library/Application Support/Google/Chrome`.
    fn chrome_dir(home: &Path) -> PathBuf {
        home.join("Library/Application Support/Google/Chrome")
    }

    /// The manifest file under `home`.
    fn manifest_file(home: &Path) -> PathBuf {
        chrome_dir(home).join("NativeMessagingHosts/dk.fremvaerk.p2pass.json")
    }

    /// `p2pass-desktop` and `p2pass-native-host` in `dir` (made if missing); the path of the
    /// first.
    fn binaries_in(dir: &Path) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("p2pass-native-host"), b"host").unwrap();
        let exe = dir.join("p2pass-desktop");
        fs::write(&exe, b"app").unwrap();
        exe
    }

    /// A temp HOME with Chrome's directory, and a fake `p2pass.app` in another temp directory.
    fn home_and_bundle() -> (tempfile::TempDir, tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(chrome_dir(home.path())).unwrap();
        let apps = tempfile::tempdir().unwrap();
        let exe = binaries_in(&apps.path().join("p2pass.app/Contents/MacOS"));
        (home, apps, exe)
    }

    /// A build outside a bundle (`cargo run`, `target/release`) never points Chrome at it, also
    /// with the host next to it; nor does a bundle whose layout or names differ.
    #[test]
    fn writes_only_from_a_bundle() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(chrome_dir(home.path())).unwrap();
        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        let not_bundles = [
            binaries_in(&root.join("target/release")),
            binaries_in(&root.join("Contents/MacOS")),
            binaries_in(&root.join("p2pass/Contents/MacOS")),
            binaries_in(&root.join("p2pass.app/Contents/Resources")),
            binaries_in(&root.join("p2pass.app/MacOS")),
            binaries_in(&root.join(".app/Contents/MacOS")),
        ];
        for exe in &not_bundles {
            assert!(!write_if_needed(exe, home.path()).unwrap(), "{exe:?}");
        }
        // Another name of the executable in a bundle.
        let dir = root.join("Other.app/Contents/MacOS");
        binaries_in(&dir);
        let other = dir.join("p2pass-desktop-old");
        fs::write(&other, b"app").unwrap();
        assert!(!write_if_needed(&other, home.path()).unwrap());
        // A relative path, from a bundle.
        let relative = Path::new("p2pass.app/Contents/MacOS/p2pass-desktop");
        assert!(!write_if_needed(relative, home.path()).unwrap());
        assert!(
            !chrome_dir(home.path())
                .join("NativeMessagingHosts")
                .exists(),
            "no directory made"
        );
    }

    /// From a bundle with the host: the first call writes the manifest (and makes the directory),
    /// a second call with the same content does not; a changed file is written again.
    #[test]
    fn writes_and_skips_when_equal() {
        let (home, _apps, exe) = home_and_bundle();
        assert!(write_if_needed(&exe, home.path()).unwrap());
        let text = fs::read_to_string(manifest_file(home.path())).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let host = exe.parent().unwrap().join("p2pass-native-host");
        let origin = format!("chrome-extension://{EXTENSION_ID}/");
        assert_eq!(
            json,
            serde_json::json!({
                "name": "dk.fremvaerk.p2pass",
                "description": "p2pass",
                "path": host.to_str().unwrap(),
                "type": "stdio",
                "allowed_origins": [origin],
            })
        );
        assert!(!write_if_needed(&exe, home.path()).unwrap(), "same content");
        assert_eq!(
            fs::read_to_string(manifest_file(home.path())).unwrap(),
            text
        );
        fs::write(manifest_file(home.path()), b"{}").unwrap();
        assert!(
            write_if_needed(&exe, home.path()).unwrap(),
            "changed content"
        );
        assert_eq!(
            fs::read_to_string(manifest_file(home.path())).unwrap(),
            text
        );
    }

    /// Without Chrome's directory nothing is written, and no directory is made.
    #[test]
    fn no_chrome_dir_no_write() {
        let home = tempfile::tempdir().unwrap();
        let apps = tempfile::tempdir().unwrap();
        let exe = binaries_in(&apps.path().join("p2pass.app/Contents/MacOS"));
        assert!(!write_if_needed(&exe, home.path()).unwrap());
        assert!(!home.path().join("Library").exists());
    }

    /// A bundle without the host next to the app writes nothing.
    #[test]
    fn no_host_no_write() {
        let (home, _apps, exe) = home_and_bundle();
        fs::remove_file(exe.parent().unwrap().join("p2pass-native-host")).unwrap();
        assert!(!write_if_needed(&exe, home.path()).unwrap());
        assert!(!manifest_file(home.path()).exists());
    }

    /// Ruling R3: the id is Chrome's id of the manifest's `key`: the SHA-256 of the DER key, its
    /// first 32 hex digits, each digit 0-f written as a-p.
    #[test]
    fn extension_id_matches_manifest() {
        let manifest = include_str!("../../../extension/src/manifest.json");
        let json: serde_json::Value = serde_json::from_str(manifest).unwrap();
        let key = json["key"].as_str().expect("the manifest has a key");
        let der = data_encoding::BASE64.decode(key.as_bytes()).unwrap();
        let digest = Sha256::digest(&der);
        let id: String = digest[..16]
            .iter()
            .flat_map(|b| [b >> 4, b & 0x0f])
            .map(|d| char::from(b'a' + d))
            .collect();
        assert_eq!(id, EXTENSION_ID);
    }
}
