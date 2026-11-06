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

use crate::codec::{from_canonical, to_canonical_zeroizing};
use crate::core::{BIOMETRIC_LOCAL_KEY, BiometricCachePayload, Core};
use crate::crypto::{LocalKey, verify_password_check};
use crate::keystore::KeyStore;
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
    /// item (R149): the master password is needed, and Touch ID must be set up again once the OS
    /// enables it. Show it as `Unavailable`; the next reads say `Unavailable` until then.
    LockedOut,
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
    pub fn status(&self) -> BiometricStatus {
        self.core.keystore().biometric_status()
    }

    /// Stores the local key for Touch ID (§4.1): deletes any old item, then adds one with the
    /// current key generation and boot session. Needs the unlocked state (`Error::Locked`);
    /// `Error::BiometricUnavailable` when the status is `Unavailable` or `LockedOut`, or the boot
    /// session does not read.
    pub fn enroll(&self) -> Result<()> {
        let keys = self.core.keystore();
        if !matches!(
            keys.biometric_status(),
            BiometricStatus::NotEnrolled | BiometricStatus::Enrolled
        ) {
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
    /// OS lockout (the item is deleted each time, R149); the password is needed.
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
            let prompt = core.keystore().open_biometric_prompt(REASON)?;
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
    /// (or a dropped sender) Cancel in the prompt.
    #[cfg(any(test, feature = "testutil"))]
    Manual(tokio::sync::oneshot::Receiver<bool>),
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
            Prompt::Manual(answer) => tokio::select! {
                biased;
                _ = watch.changed() => Err(Error::BiometricCancelled),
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
pub(crate) mod macos {
    use std::ptr::{self, NonNull};
    use std::sync::mpsc;

    use block2::RcBlock;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::Bool;
    use objc2_core_foundation::{
        CFBoolean, CFData, CFDictionary, CFError, CFRetained, CFString, CFType,
    };
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAError, LAPolicy};
    use objc2_security::{
        SecAccessControl, SecAccessControlCreateFlags, SecItemAdd, SecItemCopyMatching,
        SecItemDelete, SecTask, errSecAuthFailed, errSecInteractionNotAllowed, errSecItemNotFound,
        errSecSuccess, kSecAttrAccessControl, kSecAttrAccessGroup,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, kSecAttrAccount, kSecAttrService,
        kSecClass, kSecClassGenericPassword, kSecMatchLimit, kSecMatchLimitOne,
        kSecReturnAttributes, kSecReturnData, kSecUseAuthenticationContext,
        kSecUseDataProtectionKeychain, kSecValueData,
    };
    use tokio::sync::oneshot;
    use zeroize::Zeroizing;

    use super::{BiometricStatus, OwnerMsg, PromptHandle};
    use crate::core::BIOMETRIC_LOCAL_KEY;
    use crate::{Error, Result};

    /// The entitlement that names the Team ID of a signed build.
    const TEAM_ENTITLEMENT: &str = "com.apple.developer.team-identifier";

    // The Security result codes in use, under Rust constant names.
    const SUCCESS: i32 = errSecSuccess;
    const ITEM_NOT_FOUND: i32 = errSecItemNotFound;
    const INTERACTION_NOT_ALLOWED: i32 = errSecInteractionNotAllowed;
    const AUTH_FAILED: i32 = errSecAuthFailed;

    /// The keychain error `status` as a core error, with its code only (no OS text, R85).
    fn keychain_error(status: i32) -> Error {
        Error::KeyStore(format!("Touch ID keychain item: OSStatus {status}"))
    }

    /// `x` as the `CFType` it is (a dictionary key or value).
    fn cf<T: AsRef<CFType> + ?Sized>(x: &T) -> &CFType {
        x.as_ref()
    }

    /// The item's identity: service, account, and the access group `"<Team ID>.<service>"`.
    struct Item {
        service: CFRetained<CFString>,
        account: CFRetained<CFString>,
        group: CFRetained<CFString>,
    }

    impl Item {
        /// `None` for a build without the Team ID entitlement (unsigned or ad-hoc signed): it
        /// cannot use the data-protection keychain.
        fn new(service: &str) -> Option<Item> {
            let team = team_id()?;
            Some(Item {
                service: CFString::from_str(service),
                account: CFString::from_static_str(BIOMETRIC_LOCAL_KEY),
                group: CFString::from_str(&format!("{team}.{service}")),
            })
        }

        /// The query of the item (class, service, account, the data-protection keychain, the
        /// access group) and `extra`.
        fn query(
            &self,
            extra: &[(&CFString, &CFType)],
        ) -> CFRetained<CFDictionary<CFString, CFType>> {
            // SAFETY: the Security framework's constant keys and values: immutable statics that
            // the framework initializes before any call.
            let (class, generic, service, account, data_protection, group) = unsafe {
                (
                    kSecClass,
                    kSecClassGenericPassword,
                    kSecAttrService,
                    kSecAttrAccount,
                    kSecUseDataProtectionKeychain,
                    kSecAttrAccessGroup,
                )
            };
            let mut keys: Vec<&CFString> = vec![class, service, account, data_protection, group];
            let mut values: Vec<&CFType> = vec![
                cf(generic),
                cf(&*self.service),
                cf(&*self.account),
                cf(CFBoolean::new(true)),
                cf(&*self.group),
            ];
            for (key, value) in extra {
                keys.push(key);
                values.push(value);
            }
            CFDictionary::from_slices(&keys, &values)
        }
    }

    /// The Team ID of the running app, from its entitlement; `None` when it has none.
    fn team_id() -> Option<String> {
        // SAFETY: `SecTaskCreateFromSelf` takes only the allocator (none: the default).
        let task = unsafe { SecTask::from_self(None) }?;
        let name = CFString::from_static_str(TEAM_ENTITLEMENT);
        // SAFETY: `task` and `name` are valid CF objects; the error pointer may be null.
        let value = unsafe { task.value_for_entitlement(&name, ptr::null_mut()) }?;
        let team = value.downcast::<CFString>().ok()?.to_string();
        (!team.is_empty()).then_some(team)
    }

    /// A context that never shows UI: a keychain query that would need Touch ID fails with
    /// `errSecInteractionNotAllowed` instead.
    fn quiet_context() -> Retained<LAContext> {
        // SAFETY: `LAContext` has a plain `new`; `setInteractionNotAllowed` takes a `BOOL`.
        unsafe {
            let ctx = LAContext::new();
            ctx.setInteractionNotAllowed(true);
            ctx
        }
    }

    /// `ctx` as a `CFType`, for `kSecUseAuthenticationContext`.
    fn as_cf(ctx: &LAContext) -> &CFType {
        // SAFETY: every Objective-C object is a valid CFTypeRef for CFRetain and CFRelease, which
        // the dictionary's callbacks call; the Security framework takes an `LAContext` as the
        // value of `kSecUseAuthenticationContext`. The reference keeps the lifetime of `ctx`.
        unsafe { &*ptr::from_ref(ctx).cast::<CFType>() }
    }

    /// Takes ownership of the object a `SecItemCopyMatching` or `SecItemAdd` returned (null for
    /// none), so it is released.
    fn owned(result: *const CFType) -> Option<CFRetained<CFType>> {
        // SAFETY: the Security framework returns a +1 reference (a "Copy"/"Create" result) or
        // null; `from_raw` takes over that reference.
        NonNull::new(result.cast_mut()).map(|p| unsafe { CFRetained::from_raw(p) })
    }

    /// Whether Touch ID can evaluate on this Mac now (`can_evaluate`).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Evaluate {
        Yes,
        /// `LAErrorBiometryLockout`: the OS locked Touch ID out (R149).
        LockedOut,
        /// Any other reason (no sensor, the lid closed, no finger enrolled).
        No,
    }

    /// Whether Touch ID can evaluate on this Mac now. No UI.
    fn can_evaluate() -> Evaluate {
        autoreleasepool(|_| {
            // SAFETY: a new context; `canEvaluatePolicy:error:` only reads the policy value.
            let answer = unsafe {
                LAContext::new()
                    .canEvaluatePolicy_error(LAPolicy::DeviceOwnerAuthenticationWithBiometrics)
            };
            match answer {
                Ok(()) => Evaluate::Yes,
                Err(e) if e.code() == LAError::BiometryLockout.0 => Evaluate::LockedOut,
                Err(_) => Evaluate::No,
            }
        })
    }

    /// `BiometricApi::status` for the keychain of `service`; no UI. A lockout deletes the item
    /// (R149; the delete needs no Touch ID): `LockedOut` when there was one.
    pub(crate) fn status(service: &str) -> BiometricStatus {
        let Some(item) = Item::new(service) else {
            return BiometricStatus::Unavailable;
        };
        match can_evaluate() {
            Evaluate::Yes => {}
            Evaluate::LockedOut if matches!(delete_item(&item), Ok(true)) => {
                return BiometricStatus::LockedOut;
            }
            Evaluate::LockedOut | Evaluate::No => return BiometricStatus::Unavailable,
        }
        autoreleasepool(|_| {
            let ctx = quiet_context();
            // SAFETY: Security constants (immutable statics).
            let (attributes, limit, one, context) = unsafe {
                (
                    kSecReturnAttributes,
                    kSecMatchLimit,
                    kSecMatchLimitOne,
                    kSecUseAuthenticationContext,
                )
            };
            let query = item.query(&[
                (attributes, cf(CFBoolean::new(true))),
                (limit, cf(one)),
                (context, as_cf(&ctx)),
            ]);
            let mut result: *const CFType = ptr::null();
            // SAFETY: a dictionary of CF keys and values; `result` is a valid out pointer.
            let status = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
            drop(owned(result));
            match status {
                // The item exists; reading its data would need Touch ID.
                SUCCESS | INTERACTION_NOT_ALLOWED => BiometricStatus::Enrolled,
                ITEM_NOT_FOUND => BiometricStatus::NotEnrolled,
                // errSecMissingEntitlement (-34018) and every other failure.
                _ => BiometricStatus::Unavailable,
            }
        })
    }

    /// Replaces the item with `secret` (enrolment): delete, then add with the access control
    /// `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` + `biometryCurrentSet` (§4.1).
    pub(crate) fn add(service: &str, secret: &[u8]) -> Result<()> {
        let item = Item::new(service).ok_or(Error::BiometricUnavailable)?;
        delete_item(&item)?;
        let mut error: *mut CFError = ptr::null_mut();
        // SAFETY: the protection is the Security constant; `error` is a valid out pointer.
        let access = unsafe {
            SecAccessControl::with_flags(
                None,
                cf(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly),
                SecAccessControlCreateFlags::BiometryCurrentSet,
                &mut error,
            )
        };
        if let Some(error) = NonNull::new(error) {
            // SAFETY: a +1 CFError the call created; released here.
            drop(unsafe { CFRetained::from_raw(error) });
        }
        let access = access.ok_or_else(|| keychain_error(-1))?;
        let data = CFData::from_bytes(secret);
        // SAFETY: Security constants (immutable statics).
        let (access_key, value_key) = unsafe { (kSecAttrAccessControl, kSecValueData) };
        let query = item.query(&[(access_key, cf(&*access)), (value_key, cf(&*data))]);
        // SAFETY: a dictionary of CF keys and values; no result is asked for (null).
        let status = unsafe { SecItemAdd(query.as_ref(), ptr::null_mut()) };
        match status {
            SUCCESS => Ok(()),
            status => Err(keychain_error(status)),
        }
    }

    /// Deletes the item; a missing one is not an error, and a build without the Team ID
    /// entitlement has none. Needs no Touch ID.
    pub(crate) fn delete(service: &str) -> Result<()> {
        match Item::new(service) {
            Some(item) => delete_item(&item).map(drop),
            None => Ok(()),
        }
    }

    /// Deletes the item: `true` when there was one.
    fn delete_item(item: &Item) -> Result<bool> {
        let query = item.query(&[]);
        // SAFETY: a dictionary of CF keys and values.
        let status = unsafe { SecItemDelete(query.as_ref()) };
        match status {
            SUCCESS => Ok(true),
            ITEM_NOT_FOUND => Ok(false),
            status => Err(keychain_error(status)),
        }
    }

    /// Opens the prompt of one attempt: a new owner thread that owns its `LAContext` (R15).
    pub(crate) fn open_prompt(service: &str, reason: &str) -> Result<PromptHandle> {
        // No entitlement: no prompt for an item that cannot exist.
        team_id().ok_or(Error::BiometricUnavailable)?;
        let (result_tx, result) = oneshot::channel();
        let (to_owner, inbox) = mpsc::channel();
        let reply = to_owner.clone();
        let (service, reason) = (service.to_owned(), reason.to_owned());
        std::thread::Builder::new()
            .name("p2pass-touch-id".into())
            .spawn(move || {
                let answer = autoreleasepool(|_| owner(&service, &reason, reply, &inbox));
                // The future has gone when the send fails (a lock came first).
                let _ = result_tx.send(answer);
            })
            .map_err(|_| Error::BiometricUnavailable)?;
        Ok(PromptHandle { result, to_owner })
    }

    /// The owner thread: it creates the context, starts the evaluation and waits on its one
    /// channel. `Cancel` invalidates the context (the prompt closes; the reply then comes with
    /// `LAErrorAppCancel`); a match reads the item with the same context; any other reply is
    /// the mapped error. It returns once it has an answer; the context is released with it.
    fn owner(
        service: &str,
        reason: &str,
        reply: mpsc::Sender<OwnerMsg>,
        inbox: &mpsc::Receiver<OwnerMsg>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let item = Item::new(service).ok_or(Error::BiometricUnavailable)?;
        // SAFETY: a new context, used on this thread only.
        let ctx = unsafe { LAContext::new() };
        // No "Use Password…" button (an empty title hides it): the master password goes into
        // the lock screen's field.
        // SAFETY: the setter copies the string.
        unsafe { ctx.setLocalizedFallbackTitle(Some(&NSString::from_str(""))) };
        let block = RcBlock::new(move |ok: Bool, error: *mut NSError| {
            // SAFETY: LocalAuthentication passes null or a valid NSError for the call.
            let la_error = unsafe { error.as_ref() }.map(|e| e.code());
            // The owner thread has ended only after a reply: nothing waits for a second one.
            let _ = reply.send(OwnerMsg::Reply {
                ok: ok.as_bool(),
                la_error,
            });
        });
        // SAFETY: the policy is a valid constant, the reason is a non-empty string, and the
        // reply block is sendable (it holds an `mpsc::Sender`, which is `Send + Sync`); the
        // framework copies the block and calls it once, on its own queue. `ctx` stays alive
        // until this function returns, which is after the reply.
        unsafe {
            ctx.evaluatePolicy_localizedReason_reply(
                LAPolicy::DeviceOwnerAuthenticationWithBiometrics,
                &NSString::from_str(reason),
                &block,
            );
        }
        let mut cancelled = false;
        loop {
            match inbox.recv() {
                Ok(OwnerMsg::Cancel) => {
                    if !cancelled {
                        cancelled = true;
                        // SAFETY: `ctx` is this thread's; invalidate ends its evaluation.
                        unsafe { ctx.invalidate() };
                    }
                }
                // A match that came with or after the cancel is not used.
                Ok(OwnerMsg::Reply { .. }) if cancelled => return Err(Error::BiometricCancelled),
                Ok(OwnerMsg::Reply { ok: true, .. }) => return read(&item, &ctx),
                Ok(OwnerMsg::Reply {
                    ok: false,
                    la_error,
                }) => {
                    // R149: after the OS lockout the master password is needed, also once the
                    // device password has ended the lockout: the item goes.
                    if la_error == Some(LAError::BiometryLockout.0) {
                        let _ = delete_item(&item);
                    }
                    return Err(la_error_of(la_error));
                }
                // Every sender is gone: no reply can come.
                Err(_) => return Err(Error::BiometricCancelled),
            }
        }
    }

    /// The error of a failed evaluation: Cancel (the user's, the system's, ours, or the hidden
    /// fallback) is `BiometricCancelled`; the OS lockout `BiometricInvalidated` (the password is
    /// needed; `owner` has deleted the item, R149); anything else `BiometricUnavailable`.
    fn la_error_of(code: Option<isize>) -> Error {
        let code = code.map(LAError);
        let cancels = [
            LAError::UserCancel,
            LAError::SystemCancel,
            LAError::AppCancel,
            LAError::UserFallback,
        ];
        if code.is_some_and(|c| cancels.contains(&c)) {
            Error::BiometricCancelled
        } else if code == Some(LAError::BiometryLockout) {
            Error::BiometricInvalidated
        } else {
            Error::BiometricUnavailable
        }
    }

    /// The item's data, read with the context that has just matched. The context does not allow
    /// UI now, so the read can never show a second prompt (one that `Cancel` could not reach,
    /// as this thread waits in the read). A refused item (`errSecItemNotFound`, or
    /// `errSecAuthFailed`: the set of fingers changed) is deleted: `BiometricInvalidated`.
    fn read(item: &Item, ctx: &LAContext) -> Result<Zeroizing<Vec<u8>>> {
        // SAFETY: `ctx` is this thread's.
        unsafe { ctx.setInteractionNotAllowed(true) };
        // SAFETY: Security constants (immutable statics).
        let (data_key, limit, one, context) = unsafe {
            (
                kSecReturnData,
                kSecMatchLimit,
                kSecMatchLimitOne,
                kSecUseAuthenticationContext,
            )
        };
        let query = item.query(&[
            (data_key, cf(CFBoolean::new(true))),
            (limit, cf(one)),
            (context, as_cf(ctx)),
        ]);
        let mut result: *const CFType = ptr::null();
        // SAFETY: a dictionary of CF keys and values; `result` is a valid out pointer.
        let status = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
        let result = owned(result);
        match status {
            SUCCESS => {
                let data = result
                    .and_then(|r| r.downcast::<CFData>().ok())
                    .ok_or_else(|| keychain_error(status))?;
                Ok(Zeroizing::new(data.to_vec()))
            }
            ITEM_NOT_FOUND | AUTH_FAILED => {
                let _ = delete_item(item);
                Err(Error::BiometricInvalidated)
            }
            status => Err(keychain_error(status)),
        }
    }

    /// The Keychain probe of plan 1D Task 12 (Step 3) and the tests of this backend. They need a
    /// build signed with the profile that authorizes the access group, so they are ignored here:
    /// `apps/desktop/bundle/keychain-probe.sh` bundles this test binary, signs it as the app is
    /// signed and runs them. The only item they create is the app's own `biometric-local-key`
    /// item (R142), and they delete it again (a drop guard); they refuse to run unless the status
    /// is exactly `NotEnrolled` (R154).
    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::keystore::KeyStore;

        /// The app's Keychain service (`apps/desktop/src/main.rs`).
        const SERVICE: &str = "dk.fremvaerk.p2pass.desktop";

        /// The probe may create its item only from a signed build (the Team ID), with Touch ID
        /// that can evaluate now, and with no item of the app: exactly `NotEnrolled`
        /// (`Unavailable` cannot tell whether an item exists, R154). Else it stops here and
        /// touches nothing.
        fn require_no_item() {
            let team = team_id().expect("a signed build has the Team ID entitlement");
            let evaluate = can_evaluate();
            eprintln!("keychain probe: Team ID {team}, Touch ID {evaluate:?}");
            assert_eq!(
                evaluate,
                Evaluate::Yes,
                "Touch ID cannot evaluate now: the probe stops and touches nothing"
            );
            assert_eq!(
                status(SERVICE),
                BiometricStatus::NotEnrolled,
                "the app's Touch ID item exists: the probe stops and touches nothing"
            );
        }

        /// The probe's item: added by `add`, deleted when it drops, also on a panic (R142).
        struct ProbeItem;

        impl ProbeItem {
            fn add(secret: &[u8]) -> ProbeItem {
                add(SERVICE, secret).expect("the add succeeds (not -34018)");
                ProbeItem
            }
        }

        impl Drop for ProbeItem {
            fn drop(&mut self) {
                let deleted = delete(SERVICE);
                eprintln!("keychain probe: the item is deleted: {deleted:?}");
            }
        }

        /// No finger needed: the add succeeds from the signed bundle (not -34018), the status
        /// sees the item without a prompt, `KeyStore::get` refuses it without a keychain call,
        /// a second add replaces it, and the delete removes it.
        #[test]
        #[ignore = "needs the signed bundle of apps/desktop/bundle/keychain-probe.sh"]
        fn keychain_probe_add_status_delete() {
            require_no_item();
            let item = ProbeItem::add(b"keychain probe");
            eprintln!("keychain probe: the add succeeded");
            assert_eq!(status(SERVICE), BiometricStatus::Enrolled, "no prompt");
            let keys = KeyStore::Keychain {
                service: SERVICE.into(),
            };
            assert!(
                keys.get(BIOMETRIC_LOCAL_KEY).is_err(),
                "only the prompt reads it"
            );
            add(SERVICE, b"keychain probe 2").expect("the second add succeeds");
            drop(item);
            delete(SERVICE).expect("a second delete is no error");
            assert_eq!(status(SERVICE), BiometricStatus::NotEnrolled, "deleted");
        }

        /// By hand (it waits for a finger): the read through the Touch ID prompt returns the
        /// payload, with one prompt only. It prints the answer: `Err(KeyStore(.. OSStatus
        /// -25308))` means the keychain did not take the matched context without UI (the item
        /// stays); `Err(BiometricInvalidated)` after a real match means the read was refused with
        /// -25293 or -25300, so every attempt would delete the enrolment (report it).
        #[test]
        #[ignore = "by hand: shows the Touch ID prompt and waits for a finger"]
        fn keychain_probe_read_shows_the_prompt() {
            require_no_item();
            let item = ProbeItem::add(b"keychain probe");
            let mut handle =
                open_prompt(SERVICE, "test the Touch ID item of p2pass").expect("the prompt opens");
            let answer = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("a runtime")
                .block_on(&mut handle.result);
            drop(handle);
            drop(item);
            let answer = answer.expect("the owner thread answers");
            eprintln!(
                "keychain probe: the read answered {:?}",
                answer.as_ref().map(|payload| payload.len())
            );
            assert_eq!(&answer.expect("a match and a read")[..], b"keychain probe");
        }

        /// Deletes the app's item only: the clean-up after a probe that did not end. Caution: it
        /// also deletes a real enrolment of the app.
        #[test]
        #[ignore = "deletes the app's Touch ID item"]
        fn keychain_probe_cleanup() {
            delete(SERVICE).expect("the delete succeeds");
            assert_ne!(status(SERVICE), BiometricStatus::Enrolled);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::broadcast::error::TryRecvError;

    use super::*;
    use crate::keystore::MemoryKeyStore;
    use crate::testutil::core_in;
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
        assert_eq!(c.biometric().status(), BiometricStatus::NotEnrolled);
        assert_eq!(c.lock_state(), LockState::Locked);
        c.unlock(PW).unwrap();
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
