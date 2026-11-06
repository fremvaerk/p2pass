//! Touch ID unlock (§4.1 "Biometric cache", §7, ADR 0010, ADR 0025; plan 1D Task 12).
//!
//! Touch ID releases a cached copy of the local key: the `biometric-local-key` item, whose
//! payload is the canonical CBOR of `BiometricCachePayload` (`generation`, `boot_session`,
//! `local_key`). On macOS the item lives in the data-protection keychain, bound to
//! `biometryCurrentSet` (`macos`); only the Touch ID prompt reads it. The password is still
//! needed after a reboot (the boot session differs), after a master-password change (the
//! generation differs; `change_password` also deletes the item), after a change of the enrolled
//! fingers (the keychain refuses the item) and after the OS lockout (failure counting is the
//! OS's own: LocalAuthentication, ADR 0010; a lockout that an attempt or a status read sees
//! deletes the item, R149, so the device password that ends the lockout does not bring Touch ID
//! back without the master password).
//!
//! R179: a lockout that finds an item of p2pass sets a persistent "Touch ID lockout pending"
//! marker in the `settings` table (plaintext, written while locked like the auto-lock setting),
//! also when the delete fails. The backend has no store, so it reports what its delete found
//! (`LockoutDelete`: the status read returns it, a prompt calls its `LockoutReport`), and the
//! core writes the marker before it returns its result. While the marker is set, no attempt
//! shows a prompt (it deletes again and refuses), the status is never `Enrolled`, and `enroll`
//! refuses; the status read that finds the item gone says `LockedOut` once and clears it.
//!
//! An unlock is one prompt (SQ8: one `LAContext` per attempt, which shows the prompt, reads the
//! item and is the one `invalidate()` reaches). `LAContext` is not `Send`
//! (objc2-local-authentication-0.3.2 `src/generated/LAContext.rs:198` declares no `Send` or
//! `Sync`), so each attempt's context lives on one owner thread, and the `Send` future of
//! [`BiometricApi::unlock`] holds only channels (R15). A `Core::lock()`, also while locked,
//! cancels the prompt through `Core::lock_request_watch` and makes the key install refuse
//! (`Core::lock_requests`), as for the password unlock.

use std::future::Future;

use tokio::sync::watch;
use zeroize::Zeroizing;

use std::sync::atomic::Ordering;

use crate::codec::{from_canonical, to_canonical_zeroizing};
use crate::core::{BIOMETRIC_LOCAL_KEY, BiometricCachePayload, Core};
use crate::crypto::{LocalKey, verify_password_check};
use crate::keystore::KeyStore;
use crate::store::Store;
use crate::{Error, Result};

/// Whether Touch ID can unlock this device (`BiometricApi::status`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BiometricStatus {
    /// No Touch ID on this Mac, none enrolled, or a build that cannot use the data-protection
    /// keychain (an unsigned build: `errSecMissingEntitlement`, -34018).
    Unavailable,
    /// Touch ID works, and no item holds the local key.
    NotEnrolled,
    /// The item exists. It can still be refused at unlock: a reboot, another key generation, a
    /// changed set of fingers.
    Enrolled,
    /// This read found Touch ID locked out by the OS (too many failed matches) and deleted the
    /// item (R149), or found gone the item of an earlier lockout (the marker of R179: a delete
    /// that failed, or an attempt's lockout): the master password is needed, and Touch ID must be
    /// set up again once the OS enables it. Show it as `Unavailable`; the next reads say
    /// `Unavailable` until then. One read says it per lockout.
    LockedOut,
}

/// What the delete of an OS lockout found (R149, R179): the backend reports it to the core.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LockoutDelete {
    /// The delete removed the item.
    Deleted,
    /// There was no item of p2pass: nothing to protect (the lockout is system-wide; another
    /// app's prompt can cause it).
    NoItem,
    /// The delete failed, and the item exists (or a query could not tell: the safe side).
    Failed,
}

/// The status read of a backend (`KeyStore::biometric_status`); the core maps it to a
/// `BiometricStatus` (`Core::read_biometric_status`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum StatusRead {
    /// No lockout: `Unavailable`, `NotEnrolled` or `Enrolled`.
    Status(BiometricStatus),
    /// The OS lockout, and what its delete found.
    LockedOut(LockoutDelete),
}

/// How a prompt reports the OS lockout to the core (R179): called at most once, with what the
/// delete found, before the attempt's answer, also when a lock cancelled the attempt first (the
/// reply to the cancel is the lockout, R158). The macOS backend calls it on the prompt's owner
/// thread, which is neither the UI thread nor an async worker.
pub(crate) type LockoutReport = Box<dyn FnOnce(LockoutDelete) + Send + 'static>;

/// The `settings` key of the "Touch ID lockout pending" marker (R179). Present: set.
const LOCKOUT_PENDING: &str = "touch_id_lockout_pending";

/// Whether the store holds the marker (`Core::open`). A read that fails counts as set: Touch ID
/// then needs the password (the safe side).
pub(crate) fn lockout_marker_set(store: &Store) -> bool {
    !matches!(store.setting(LOCKOUT_PENDING), Ok(None))
}

/// Touch ID unlock (`Core::biometric`).
pub struct BiometricApi<'a> {
    core: &'a Core,
}

/// The reason in the Touch ID prompt: macOS shows "“p2pass” is trying to unlock p2pass.".
const REASON: &str = "unlock p2pass";

impl Core {
    pub fn biometric(&self) -> BiometricApi<'_> {
        BiometricApi { core: self }
    }
}

impl BiometricApi<'_> {
    /// Whether Touch ID can unlock (no prompt; a keychain query). Call it off the UI thread.
    ///
    /// R179: while the lockout marker is set, it deletes the item again: `Unavailable` while the
    /// delete fails; once the item is gone, `LockedOut`, and only this read clears the marker (so
    /// the desktop's re-enrol obligation, R150, always gets its `LockedOut`, R164).
    pub fn status(&self) -> BiometricStatus {
        if self.core.lockout_pending() {
            return self.core.retry_lockout_delete();
        }
        self.core.read_biometric_status()
    }

    /// Stores the local key for Touch ID (§4.1): deletes any old item, then adds one with the
    /// current key generation and boot session. Needs the unlocked state (`Error::Locked`);
    /// `Error::BiometricUnavailable` when the status is `Unavailable` or `LockedOut`, or the boot
    /// session does not read. R179: also while the lockout marker is set (an item may survive;
    /// and the next status read would delete a new one).
    pub fn enroll(&self) -> Result<()> {
        let keys = self.core.keystore();
        if self.core.lockout_pending()
            || !matches!(
                self.core.read_biometric_status(),
                BiometricStatus::NotEnrolled | BiometricStatus::Enrolled
            )
        {
            return Err(Error::BiometricUnavailable);
        }
        let boot_session = boot_session();
        if boot_session == 0 {
            return Err(Error::BiometricUnavailable);
        }
        let payload = {
            // The local key and its generation change together under the store mutex
            // (`change_password`).
            let _store = self.core.store();
            self.core.with_unlocked(|u| {
                Ok(BiometricCachePayload {
                    generation: u.generations().0,
                    boot_session,
                    local_key: u.local_key().as_bytes().to_vec(),
                })
            })?
        };
        let item = to_canonical_zeroizing(&payload)?;
        drop(payload);
        keys.delete(BIOMETRIC_LOCAL_KEY)?;
        keys.put(BIOMETRIC_LOCAL_KEY, &item)
    }

    /// Deletes the item: Touch ID no longer unlocks. A missing item is not an error.
    pub fn disable(&self) -> Result<()> {
        self.core.keystore().delete(BIOMETRIC_LOCAL_KEY)
    }

    /// Shows the Touch ID prompt; on a match the core unlocks with the cached local key (and
    /// broadcasts `Unlocked`, as the password unlock does). `Ok` only after a match in this
    /// attempt (R148): a caller may treat `Ok` as "the user authenticated now".
    ///
    /// The attempt counts from this call, not from the first poll of the future: a `lock()`
    /// after the call (also while locked; in the desktop only ⌘L / menu Lock and the sleep lock
    /// call it then) closes the prompt and makes the future return
    /// `Error::BiometricCancelled`, or `Error::Locked` when the match came first. Cancel in the
    /// prompt is `BiometricCancelled`. `BiometricInvalidated`: a reboot, another key
    /// generation, a cached key that fails the password check, a changed set of fingers or the
    /// OS lockout (the item is deleted each time, R149); the password is needed. R179: while the
    /// lockout marker is set, it shows no prompt: it deletes the item again (the blocking pool)
    /// and returns `BiometricInvalidated`, whatever the delete gives.
    /// `BiometricUnavailable`: no Touch ID, or the match failed. On a core that is unlocked when
    /// the future runs, it shows no prompt and returns `BiometricCancelled` (no match, so no
    /// `Ok`); a core that another unlock opens while the prompt waits still needs the match.
    pub fn unlock(&self) -> impl Future<Output = Result<()>> + Send + 'static {
        // R15: subscribe first, then read the count; a lock in between shows as a change.
        let mut watch = self.core.lock_request_watch();
        let requests = self.core.lock_requests();
        let core = self.core.clone();
        async move {
            // R148: nothing to unlock, and no match: never `Ok`.
            if core.current().is_some() {
                return Err(Error::BiometricCancelled);
            }
            // A lock since the call: no prompt at all.
            if watch.has_changed().unwrap_or(true) {
                return Err(Error::BiometricCancelled);
            }
            // R179: an item of an earlier lockout may survive: no prompt, the password.
            if core.lockout_pending() {
                let retry = core.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    retry.keystore().delete(BIOMETRIC_LOCAL_KEY)
                })
                .await;
                return Err(Error::BiometricInvalidated);
            }
            let reporter = core.clone();
            let report: LockoutReport = Box::new(move |found| reporter.note_lockout(found));
            let prompt = core.keystore().open_biometric_prompt(REASON, report)?;
            let item = prompt.answer(&mut watch, core.keystore()).await?;
            // The key install reads the store and decrypts the index: the blocking pool, not
            // the async worker that polls this future.
            let unlock =
                tokio::task::spawn_blocking(move || core.unlock_with_cache(&item, requests));
            match unlock.await {
                Ok(result) => result,
                Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                // The runtime shuts down.
                Err(_) => Err(Error::BiometricCancelled),
            }
        }
    }
}

impl Core {
    /// R179: the "Touch ID lockout pending" marker is set.
    pub(crate) fn lockout_pending(&self) -> bool {
        self.lockout_pending_flag().load(Ordering::SeqCst)
    }

    /// R179: a backend found the OS lockout, and its delete found `found`. An item of p2pass
    /// (deleted now, or still there) sets the marker; no item sets nothing. A marker that does
    /// not save is still kept in memory: this process refuses Touch ID until a status read finds
    /// the item gone.
    pub(crate) fn note_lockout(&self, found: LockoutDelete) {
        if found == LockoutDelete::NoItem {
            return;
        }
        self.lockout_pending_flag().store(true, Ordering::SeqCst);
        if let Err(e) = self
            .store()
            .tx(|tx| Store::set_setting(tx, LOCKOUT_PENDING, "1"))
        {
            eprintln!("p2pass: the Touch ID lockout marker did not save: {e}");
        }
    }

    /// The backend's status read, with its lockout mapped (R149, R179): a lockout that deleted
    /// the item is `LockedOut` (this read learns of it and ends it: no marker to keep); one with
    /// no item is `Unavailable`; one whose delete failed sets the marker and is `Unavailable`.
    pub(crate) fn read_biometric_status(&self) -> BiometricStatus {
        match self.keystore().biometric_status() {
            StatusRead::Status(status) => status,
            StatusRead::LockedOut(LockoutDelete::Deleted) => BiometricStatus::LockedOut,
            StatusRead::LockedOut(LockoutDelete::NoItem) => BiometricStatus::Unavailable,
            StatusRead::LockedOut(found @ LockoutDelete::Failed) => {
                self.note_lockout(found);
                BiometricStatus::Unavailable
            }
        }
    }

    /// R179: the status while the marker is set. The item is deleted again: `Unavailable` while
    /// that fails; once it is gone, the marker is cleared (stored first, then the cache) and the
    /// read says `LockedOut`. A clear that does not save keeps the marker for the next read.
    fn retry_lockout_delete(&self) -> BiometricStatus {
        if let Err(e) = self.keystore().delete(BIOMETRIC_LOCAL_KEY) {
            eprintln!("p2pass: the Touch ID item of a lockout did not delete: {e}");
            return BiometricStatus::Unavailable;
        }
        match self
            .store()
            .tx(|tx| Store::delete_setting(tx, LOCKOUT_PENDING))
        {
            Ok(()) => {
                self.lockout_pending_flag().store(false, Ordering::SeqCst);
                BiometricStatus::LockedOut
            }
            Err(e) => {
                eprintln!("p2pass: the Touch ID lockout marker did not clear: {e}");
                BiometricStatus::Unavailable
            }
        }
    }

    /// After a match: the item's payload `item` unlocks when `check_cache` says `Use` and its key
    /// passes the stored password check; otherwise the item is deleted (best effort) and the
    /// password is needed. `requests` is the lock count read when the unlock was called.
    fn unlock_with_cache(&self, item: &[u8], requests: u64) -> Result<()> {
        self.test_hook("biometric_after_match");
        let setup = self.store().device_setup()?.ok_or(Error::NeedsSetup)?;
        let local_key = from_canonical::<BiometricCachePayload>(item)
            .ok()
            .filter(|p| {
                matches!(
                    check_cache(p, setup.key_generation, boot_session()),
                    Verdict::Use
                )
            })
            .and_then(|p| <[u8; 32]>::try_from(p.local_key.as_slice()).ok())
            .map(LocalKey::from_bytes)
            // A key of another store (a database made again after a reinstall) or damage.
            .filter(|key| verify_password_check(key, &setup.password_check));
        let Some(local_key) = local_key else {
            let _ = self.keystore().delete(BIOMETRIC_LOCAL_KEY);
            return Err(Error::BiometricInvalidated);
        };
        self.unlock_with_key(local_key, &setup, requests)
    }
}

/// What `check_cache` decides about a cached local key.
#[derive(Debug)]
pub(crate) enum Verdict {
    Use,
    DeleteAndRequirePassword,
}

/// The key of `p` is usable when it belongs to the current `key_generation` (no master-password
/// change since) and to this `boot_session` (no reboot since, §4.1). A boot session of 0 (the
/// read failed) never matches.
pub(crate) fn check_cache(
    p: &BiometricCachePayload,
    key_generation: u64,
    boot_session: u64,
) -> Verdict {
    if p.generation == key_generation && p.boot_session == boot_session && boot_session != 0 {
        Verdict::Use
    } else {
        Verdict::DeleteAndRequirePassword
    }
}

/// The boot session of this Mac (§4.1, amended by R151): `sysctl kern.bootsessionuuid`, a UUID
/// that changes only when the Mac boots, folded to a u64 (`boot_uuid_session`); 0 when it does
/// not read. Not `kern.boottime`: the kernel moves that when the calendar clock is stepped
/// (settimeofday, an NTP step), which would end the enrolment without a boot.
#[cfg(target_os = "macos")]
pub(crate) fn boot_session() -> u64 {
    let mut text = [0u8; 64];
    let mut size = text.len();
    // SAFETY: the name is a NUL-terminated C string; `text` and `size` are valid for writes, and
    // `size` holds the length of `text`, so the kernel writes at most that many bytes (it fails
    // with ENOMEM instead of a longer write); no new value is set (null, 0).
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            text.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size > text.len() {
        return 0;
    }
    std::str::from_utf8(&text[..size]).map_or(0, boot_uuid_session)
}

/// A UUID's 128 bits (32 hex digits; dashes, a trailing NUL and white space are ignored) folded
/// to the payload's u64: the two halves XORed. Anything else, and a fold that gives 0, is 0
/// (never a match, `check_cache`).
pub(crate) fn boot_uuid_session(text: &str) -> u64 {
    let digits: String = text
        .trim_end_matches(['\0', '\n', ' '])
        .chars()
        .filter(|c| *c != '-')
        .collect();
    if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return 0;
    }
    let Ok(bits) = u128::from_str_radix(&digits, 16) else {
        return 0;
    };
    // The two halves of the 128 bits.
    let (high, low) = ((bits >> 64) as u64, bits as u64);
    high ^ low
}

/// Off macOS there is no Touch ID backend; the memory store's test double uses one fixed
/// session.
#[cfg(not(target_os = "macos"))]
pub(crate) fn boot_session() -> u64 {
    1
}

/// An open Touch ID prompt (`KeyStore::open_biometric_prompt`).
pub(crate) enum Prompt {
    /// The macOS prompt of one `LAContext` on its owner thread.
    #[cfg(target_os = "macos")]
    LocalAuthentication(PromptHandle),
    /// The test double of `MemoryKeyStore` (`testutil`): `true` is a matching finger, `false`
    /// (or a dropped sender) Cancel in the prompt. `report` is the core's (R179): a lock while
    /// the double has Touch ID locked out gets the lockout as the reply to its cancel, as on
    /// macOS (R158).
    #[cfg(any(test, feature = "testutil"))]
    Manual {
        answer: tokio::sync::oneshot::Receiver<bool>,
        report: LockoutReport,
    },
}

impl Prompt {
    /// The answer of the prompt: the item's payload after a match. A change of `watch` (a
    /// `lock()`) first closes the prompt and returns `BiometricCancelled`. `keys` reads the item
    /// of the test double.
    #[cfg_attr(not(any(test, feature = "testutil")), allow(unused_variables))]
    async fn answer(
        self,
        watch: &mut watch::Receiver<u64>,
        keys: &KeyStore,
    ) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            #[cfg(target_os = "macos")]
            Prompt::LocalAuthentication(mut handle) => tokio::select! {
                biased;
                // A change, or a dropped sender (the core is gone): close the prompt. The send
                // fails only when the owner thread has ended (the reply came first); ignored.
                _ = watch.changed() => {
                    let _ = handle.to_owner.send(OwnerMsg::Cancel);
                    Err(Error::BiometricCancelled)
                }
                // The owner thread ended without an answer (it panicked).
                answer = &mut handle.result => answer.unwrap_or(Err(Error::BiometricUnavailable)),
            },
            #[cfg(any(test, feature = "testutil"))]
            Prompt::Manual { answer, report } => tokio::select! {
                biased;
                _ = watch.changed() => {
                    if let KeyStore::Memory(double) = keys
                        && let Some(found) = double.lockout_reply()
                    {
                        report(found);
                    }
                    Err(Error::BiometricCancelled)
                }
                matched = answer => match matched {
                    Ok(true) => keys
                        .get(BIOMETRIC_LOCAL_KEY)?
                        .ok_or(Error::BiometricInvalidated),
                    Ok(false) | Err(_) => Err(Error::BiometricCancelled),
                },
            },
        }
    }
}

/// The `Send` side of one macOS prompt (R15): the future waits on `result` and sends `Cancel`
/// into `to_owner`. Dropping the handle (a dropped unlock future) cancels the prompt too.
#[cfg(target_os = "macos")]
pub(crate) struct PromptHandle {
    /// The item payload, read on the owner thread; or why there is none.
    result: tokio::sync::oneshot::Receiver<Result<Zeroizing<Vec<u8>>>>,
    to_owner: std::sync::mpsc::Sender<OwnerMsg>,
}

#[cfg(target_os = "macos")]
impl Drop for PromptHandle {
    fn drop(&mut self) {
        // The owner thread has ended when the send fails: nothing to cancel.
        let _ = self.to_owner.send(OwnerMsg::Cancel);
    }
}

/// What the owner thread waits for, on one channel (review N4: it cannot wait on the
/// LocalAuthentication reply and a separate cancel channel at once): the reply block sends
/// `Reply`, the future `Cancel`.
#[cfg(target_os = "macos")]
pub(crate) enum OwnerMsg {
    Reply { ok: bool, la_error: Option<isize> },
    Cancel,
}

/// The macOS backend: the data-protection keychain item and the LocalAuthentication prompt.
///
/// Every call into the Security and LocalAuthentication frameworks is `unsafe` in objc2; each
/// one says below why its arguments are valid. CoreFoundation copies of the payload (`CFData`)
/// belong to CoreFoundation and are not wiped when they are released.
#[cfg(target_os = "macos")]
pub(crate) mod macos;

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast::error::TryRecvError;

    use super::*;
    use crate::keystore::MemoryKeyStore;
    use crate::testutil::{core_in, reopen};
    use crate::{CoreEvent, LockState};

    const PW: &str = "correct horse";

    fn p(generation: u64, boot_session: u64) -> BiometricCachePayload {
        BiometricCachePayload {
            generation,
            boot_session,
            local_key: vec![7; 32],
        }
    }

    #[test]
    fn check_cache_table() {
        assert!(matches!(check_cache(&p(3, 9), 3, 9), Verdict::Use));
        // Password changed.
        assert!(matches!(
            check_cache(&p(2, 9), 3, 9),
            Verdict::DeleteAndRequirePassword
        ));
        // Reboot.
        assert!(matches!(
            check_cache(&p(3, 8), 3, 9),
            Verdict::DeleteAndRequirePassword
        ));
        // No boot session (the read failed): never a match.
        assert!(matches!(
            check_cache(&p(3, 0), 3, 0),
            Verdict::DeleteAndRequirePassword
        ));
    }

    /// R151: the boot session folds the 128 bits of `kern.bootsessionuuid` into a u64 (the two
    /// halves XORed); anything that is not a UUID is 0, which never matches.
    #[test]
    fn boot_uuid_folds_to_a_session() {
        assert_eq!(
            boot_uuid_session("00112233-4455-6677-8899-AABBCCDDEEFF"),
            0x0011_2233_4455_6677 ^ 0x8899_aabb_ccdd_eeff
        );
        assert_eq!(
            boot_uuid_session("31d86b01-4582-4bb3-89d2-6906112e197e\n"),
            0x31d8_6b01_4582_4bb3 ^ 0x89d2_6906_112e_197e
        );
        for bad in [
            "",
            "not a uuid",
            "00112233-4455-6677-8899-AABBCCDDEEF",
            "0011223344556677",
        ] {
            assert_eq!(boot_uuid_session(bad), 0, "{bad:?}");
        }
    }

    #[test]
    fn boot_session_is_stable_and_not_zero() {
        let first = boot_session();
        assert_ne!(first, 0);
        assert_eq!(boot_session(), first);
    }

    /// A set-up core with a vault, Touch ID enrolled, then locked.
    fn enrolled() -> (tempfile::TempDir, Core, MemoryKeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        ks.set_biometric_available(true);
        c.setup(PW).unwrap();
        c.vault().create("Work").unwrap();
        c.biometric().enroll().unwrap();
        c.lock();
        (dir, c, ks)
    }

    /// Lets the spawned unlock run (this is a current-thread runtime) until its prompt is open.
    async fn prompt_open(ks: &MemoryKeyStore) {
        for _ in 0..10_000 {
            if ks.open_biometric_prompts() == 1 {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("no Touch ID prompt opened");
    }

    /// The end of a spawned unlock; the test fails after 10 s instead of waiting forever.
    async fn ended(unlock: tokio::task::JoinHandle<Result<()>>) -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(10), unlock)
            .await
            .expect("the unlock ended")
            .expect("the unlock did not panic")
    }

    /// The item of `ks`, decoded.
    fn item(ks: &MemoryKeyStore) -> Option<BiometricCachePayload> {
        KeyStore::Memory(ks.clone())
            .get(BIOMETRIC_LOCAL_KEY)
            .unwrap()
            .map(|b| from_canonical(&b).unwrap())
    }

    #[tokio::test]
    async fn lock_cancels_pending_biometric_unlock() {
        let (_dir, c, ks) = enrolled();
        let mut events = c.events();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        // A lock while locked: no `Locked` event; the watch wakes the unlock.
        c.lock();
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricCancelled)),
            "{result:?}"
        );
        assert_eq!(ks.open_biometric_prompts(), 0, "the prompt closed");
        assert_eq!(c.lock_state(), LockState::Locked);
        assert!(matches!(events.try_recv(), Err(TryRecvError::Empty)));
        assert!(item(&ks).is_some(), "the item stays");
    }

    #[tokio::test]
    async fn lock_after_prompt_reply_never_unlocks() {
        // The match, then a lock before the unlock runs on: the prompt's answer and the lock are
        // both there when the future runs again (this thread runs it).
        let (_dir, c, ks) = enrolled();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(true));
        c.lock();
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::Locked | Error::BiometricCancelled)),
            "{result:?}"
        );
        assert_eq!(c.lock_state(), LockState::Locked);

        // The future has the payload already when the lock comes (in the blocking half, before
        // the install): the install refuses.
        c.set_test_hook("biometric_after_match", Core::lock);
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(true));
        let result = ended(unlock).await;
        assert!(matches!(result, Err(Error::Locked)), "{result:?}");
        assert_eq!(c.lock_state(), LockState::Locked);
    }

    #[tokio::test]
    async fn enroll_then_unlock_with_manual_prompt() {
        let (_dir, c, ks) = enrolled();
        assert_eq!(c.biometric().status(), BiometricStatus::Enrolled);
        let cached = item(&ks).expect("the item");
        assert_eq!(
            (cached.generation, cached.boot_session),
            (0, boot_session())
        );
        let mut events = c.events();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(true));
        ended(unlock).await.unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
        // The vault key unwrapped with the cached local key.
        assert_eq!(c.vault().list().unwrap()[0].name, "Work");
        let mut unlocked = false;
        while let Ok(event) = events.try_recv() {
            unlocked |= matches!(event, CoreEvent::Unlocked);
        }
        assert!(unlocked, "Unlocked is broadcast");

        // On an unlocked core: no prompt, and no `Ok` (R148).
        assert!(matches!(
            c.biometric().unlock().await,
            Err(Error::BiometricCancelled)
        ));
        assert_eq!(ks.open_biometric_prompts(), 0);

        // Cancel in the prompt: still locked, the item stays, the password works.
        c.lock();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(false));
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricCancelled)),
            "{result:?}"
        );
        assert_eq!(c.lock_state(), LockState::Locked);
        assert!(item(&ks).is_some());
        c.unlock(PW).unwrap();

        // Disable: no item, NotEnrolled; a disable again is no error.
        c.biometric().disable().unwrap();
        c.biometric().disable().unwrap();
        assert!(item(&ks).is_none());
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
    }

    #[tokio::test]
    async fn reboot_deletes_item_and_requires_password() {
        let (_dir, c, ks) = enrolled();
        // The item of the current generation and key, from another boot session.
        let mut cached = item(&ks).expect("the item");
        cached.boot_session += 1;
        KeyStore::Memory(ks.clone())
            .put(
                BIOMETRIC_LOCAL_KEY,
                &to_canonical_zeroizing(&cached).unwrap(),
            )
            .unwrap();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(true));
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert!(item(&ks).is_none(), "the item is deleted");
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        assert_eq!(c.lock_state(), LockState::Locked);
        c.unlock(PW).unwrap();
    }

    /// The generation check (1A carry-forward): an item from before a password change (a crash
    /// between the commit and the delete) is refused and deleted; so is a key that fails the
    /// password check (an item of another store), and a payload that does not decode.
    #[tokio::test]
    async fn stale_or_foreign_items_are_deleted_and_refused() {
        let (_dir, c, ks) = enrolled();
        let keys = KeyStore::Memory(ks.clone());
        let old = keys.get(BIOMETRIC_LOCAL_KEY).unwrap().expect("the item");
        c.unlock(PW).unwrap();
        c.change_password(PW, "new password").unwrap();
        assert!(item(&ks).is_none(), "change_password deletes the item");
        let mut current = item_of(&c);
        current.local_key = vec![9; 32];
        let wrong_key = to_canonical_zeroizing(&current).unwrap();
        c.lock();
        for bytes in [&old[..], &wrong_key[..], b"not cbor"] {
            keys.put(BIOMETRIC_LOCAL_KEY, bytes).unwrap();
            let unlock = tokio::spawn(c.biometric().unlock());
            prompt_open(&ks).await;
            assert!(ks.answer_biometric_prompt(true));
            let result = ended(unlock).await;
            assert!(
                matches!(result, Err(Error::BiometricInvalidated)),
                "{result:?}"
            );
            assert!(item(&ks).is_none(), "deleted");
            assert_eq!(c.lock_state(), LockState::Locked);
        }
        c.unlock("new password").unwrap();
    }

    /// A payload of the current generation and boot session (its key is the caller's).
    fn item_of(c: &Core) -> BiometricCachePayload {
        let generation = c.store().device_setup().unwrap().unwrap().key_generation;
        BiometricCachePayload {
            generation,
            boot_session: boot_session(),
            local_key: Vec::new(),
        }
    }

    /// R15, R24: the attempt counts from the call of `unlock`, so a lock before the future first
    /// runs cancels it without a prompt; a dropped unlock closes its prompt.
    #[tokio::test]
    async fn a_lock_before_the_first_poll_cancels_without_a_prompt() {
        let (_dir, c, ks) = enrolled();
        let unlock = tokio::spawn(c.biometric().unlock());
        c.lock();
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricCancelled)),
            "{result:?}"
        );
        assert!(!ks.answer_biometric_prompt(true), "no prompt opened");

        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        unlock.abort();
        let _ = unlock.await;
        assert_eq!(ks.open_biometric_prompts(), 0, "the prompt closed");
        assert_eq!(c.lock_state(), LockState::Locked);
    }

    /// R148: an attempt is Ok only after a match in this attempt. On an unlocked core there is no
    /// prompt and no `Ok`; an attempt whose core a password unlock opened while its prompt waits
    /// is still not `Ok` without a match.
    #[tokio::test]
    async fn no_ok_without_a_match() {
        let (_dir, c, ks) = enrolled();
        c.unlock(PW).unwrap();
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricCancelled)),
            "{result:?}"
        );
        assert_eq!(ks.open_biometric_prompts(), 0, "no prompt");

        c.lock();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        c.unlock(PW).unwrap();
        assert!(ks.answer_biometric_prompt(false));
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricCancelled)),
            "{result:?}"
        );
    }

    /// R149 (spec §2, ADR 0010: the password after the OS biometric lockout): a lockout deletes
    /// the item, whether a status read or an attempt sees it; when the OS enables Touch ID again,
    /// it is `NotEnrolled`, and no attempt unlocks without a new enrolment.
    #[tokio::test]
    async fn lockout_deletes_the_item_and_needs_a_new_enrolment() {
        let (_dir, c, ks) = enrolled();
        ks.set_biometric_lockout(true);
        assert_eq!(c.biometric().status(), BiometricStatus::LockedOut);
        assert!(item(&ks).is_none(), "the status read deleted the item");
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        ks.set_biometric_lockout(false);
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(true));
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert_eq!(c.lock_state(), LockState::Locked);

        // An attempt sees the lockout: the item goes, the password is needed.
        c.unlock(PW).unwrap();
        c.biometric().enroll().unwrap();
        c.lock();
        ks.set_biometric_lockout(true);
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert!(item(&ks).is_none(), "the attempt deleted the item");
        assert!(matches!(
            c.biometric().enroll(),
            Err(Error::BiometricUnavailable | Error::Locked)
        ));
        ks.set_biometric_lockout(false);
        // R179, R164: the attempt's lockout set the marker: one `LockedOut`, then `NotEnrolled`.
        assert_eq!(c.biometric().status(), BiometricStatus::LockedOut);
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        assert_eq!(c.lock_state(), LockState::Locked);
        c.unlock(PW).unwrap();
    }

    /// R179 (Codex final review 3): a lockout whose delete fails leaves a persistent marker in
    /// core. Once the OS ends the lockout, the surviving item does not make the status `Enrolled`,
    /// and no attempt can unlock with it: the attempt retries the delete and refuses with no
    /// prompt; `enroll` refuses. The marker survives a reopen. When the delete works again, one
    /// read says `LockedOut` (and clears the marker), then `NotEnrolled`.
    #[tokio::test]
    async fn a_lockout_whose_delete_fails_needs_the_password_until_the_item_is_gone() {
        let (dir, c, ks) = enrolled();
        ks.set_biometric_delete_fails(true);
        ks.set_biometric_lockout(true);
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        assert!(item(&ks).is_some(), "the delete failed");
        // The device password ends the lockout; the item is still there.
        ks.set_biometric_lockout(false);
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert_eq!(ks.open_biometric_prompts(), 0, "no prompt");
        assert_eq!(c.lock_state(), LockState::Locked);
        c.unlock(PW).unwrap();
        assert!(matches!(
            c.biometric().enroll(),
            Err(Error::BiometricUnavailable)
        ));
        c.lock();

        // A restart keeps the marker.
        drop(c);
        let c = reopen(dir.path(), &ks);
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert_eq!(ks.open_biometric_prompts(), 0, "no prompt");

        // The delete works again.
        ks.set_biometric_delete_fails(false);
        assert_eq!(c.biometric().status(), BiometricStatus::LockedOut);
        assert!(item(&ks).is_none());
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        c.unlock(PW).unwrap();
        c.biometric().enroll().unwrap();
        assert_eq!(c.biometric().status(), BiometricStatus::Enrolled);
    }

    /// R179: an attempt that meets the lockout, whose delete fails, sets the marker too: after
    /// the lockout the status is not `Enrolled` and the next attempt refuses with no prompt.
    #[tokio::test]
    async fn an_attempt_in_a_lockout_whose_delete_fails_sets_the_marker() {
        let (_dir, c, ks) = enrolled();
        ks.set_biometric_delete_fails(true);
        ks.set_biometric_lockout(true);
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert!(item(&ks).is_some(), "the delete failed");
        ks.set_biometric_lockout(false);
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        assert_eq!(ks.open_biometric_prompts(), 0, "no prompt");
        ks.set_biometric_delete_fails(false);
        assert_eq!(c.biometric().status(), BiometricStatus::LockedOut);
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        assert_eq!(c.lock_state(), LockState::Locked);
        c.unlock(PW).unwrap();
    }

    /// R179, R164: a lock cancels the prompt, and the reply that comes is the lockout (it deletes
    /// the item, R158): the attempt ends `BiometricCancelled`, and the next status read says
    /// `LockedOut` once, so the desktop gets its re-enrol obligation (R150).
    #[tokio::test]
    async fn a_cancel_then_a_lockout_reply_gives_one_locked_out() {
        let (_dir, c, ks) = enrolled();
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        ks.set_biometric_lockout(true);
        c.lock();
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricCancelled)),
            "{result:?}"
        );
        assert!(item(&ks).is_none(), "the lockout reply deleted the item");
        ks.set_biometric_lockout(false);
        assert_eq!(c.biometric().status(), BiometricStatus::LockedOut);
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
    }

    /// R179: the OS lockout is system-wide (another app's prompt can cause it). With no item of
    /// p2pass there is nothing to delete: no marker, `Unavailable` during the lockout and
    /// `NotEnrolled` after it, never `LockedOut`.
    #[tokio::test]
    async fn a_lockout_with_no_item_sets_no_marker() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        ks.set_biometric_available(true);
        c.setup(PW).unwrap();
        c.lock();
        ks.set_biometric_lockout(true);
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        let result = ended(tokio::spawn(c.biometric().unlock())).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );
        ks.set_biometric_lockout(false);
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        c.unlock(PW).unwrap();
        c.biometric().enroll().unwrap();
        assert_eq!(c.biometric().status(), BiometricStatus::Enrolled);
    }

    #[tokio::test]
    async fn enroll_needs_unlocked_and_touch_id() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        // A memory store has no Touch ID until a test turns it on (1A behaviour).
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        ks.set_biometric_available(true);
        assert!(matches!(c.biometric().enroll(), Err(Error::Locked)));
        c.setup(PW).unwrap();
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        c.lock();
        assert!(matches!(c.biometric().enroll(), Err(Error::Locked)));
        assert!(item(&ks).is_none());
        // Not enrolled: a match finds no item.
        let unlock = tokio::spawn(c.biometric().unlock());
        prompt_open(&ks).await;
        assert!(ks.answer_biometric_prompt(true));
        let result = ended(unlock).await;
        assert!(
            matches!(result, Err(Error::BiometricInvalidated)),
            "{result:?}"
        );

        // No Touch ID: Unavailable, no enrolment, no prompt.
        c.unlock(PW).unwrap();
        ks.set_biometric_available(false);
        assert_eq!(c.biometric().status(), BiometricStatus::Unavailable);
        assert!(matches!(
            c.biometric().enroll(),
            Err(Error::BiometricUnavailable)
        ));
        c.lock();
        assert!(matches!(
            c.biometric().unlock().await,
            Err(Error::BiometricUnavailable)
        ));
        assert_eq!(ks.open_biometric_prompts(), 0);
    }
}
