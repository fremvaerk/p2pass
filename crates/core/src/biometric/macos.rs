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
    SecAccessControl, SecAccessControlCreateFlags, SecItemAdd, SecItemCopyMatching, SecItemDelete,
    SecTask, errSecAuthFailed, errSecInteractionNotAllowed, errSecItemNotFound, errSecSuccess,
    kSecAttrAccessControl, kSecAttrAccessGroup, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
    kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecMatchLimit,
    kSecMatchLimitOne, kSecReturnAttributes, kSecReturnData, kSecUseAuthenticationContext,
    kSecUseDataProtectionKeychain, kSecValueData,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{BiometricStatus, LockoutDelete, LockoutReport, OwnerMsg, PromptHandle, StatusRead};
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
    fn query(&self, extra: &[(&CFString, &CFType)]) -> CFRetained<CFDictionary<CFString, CFType>> {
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

/// The status read of the keychain of `service` (`KeyStore::biometric_status`); no UI. A lockout
/// deletes the item (R149; the delete needs no Touch ID) and reports what the delete found
/// (R179).
pub(crate) fn status(service: &str) -> StatusRead {
    let Some(item) = Item::new(service) else {
        return StatusRead::Status(BiometricStatus::Unavailable);
    };
    match can_evaluate() {
        Evaluate::Yes => {}
        Evaluate::LockedOut => return StatusRead::LockedOut(lockout_delete(&item)),
        Evaluate::No => return StatusRead::Status(BiometricStatus::Unavailable),
    }
    StatusRead::Status(match item_exists(&item) {
        Some(true) => BiometricStatus::Enrolled,
        Some(false) => BiometricStatus::NotEnrolled,
        None => BiometricStatus::Unavailable,
    })
}

/// The delete of the OS lockout (R149) and what it found (R179). A failed delete asks whether the
/// item exists; when the query cannot tell, it counts as an item (the safe side: the core keeps
/// its marker, and the master password is needed).
fn lockout_delete(item: &Item) -> LockoutDelete {
    match delete_item(item) {
        Ok(true) => LockoutDelete::Deleted,
        Ok(false) => LockoutDelete::NoItem,
        Err(e) => {
            // R158: no user text (R85); a manual run can see it.
            eprintln!("p2pass: the Touch ID item did not delete in a lockout: {e}");
            if item_exists(item) == Some(false) {
                LockoutDelete::NoItem
            } else {
                LockoutDelete::Failed
            }
        }
    }
}

/// Whether the item exists: an attributes query with a context that allows no UI, so no prompt.
/// `None` when the query fails (`errSecMissingEntitlement`, -34018, and every other failure).
fn item_exists(item: &Item) -> Option<bool> {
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
            SUCCESS | INTERACTION_NOT_ALLOWED => Some(true),
            ITEM_NOT_FOUND => Some(false),
            // errSecMissingEntitlement (-34018) and every other failure.
            _ => None,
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

/// Opens the prompt of one attempt: a new owner thread that owns its `LAContext` (R15). A lockout
/// reply calls `report` on that thread (R179).
pub(crate) fn open_prompt(
    service: &str,
    reason: &str,
    report: LockoutReport,
) -> Result<PromptHandle> {
    // No entitlement: no prompt for an item that cannot exist.
    team_id().ok_or(Error::BiometricUnavailable)?;
    let (result_tx, result) = oneshot::channel();
    let (to_owner, inbox) = mpsc::channel();
    let reply = to_owner.clone();
    let (service, reason) = (service.to_owned(), reason.to_owned());
    std::thread::Builder::new()
        .name("p2pass-touch-id".into())
        .spawn(move || {
            let answer = autoreleasepool(|_| owner(&service, &reason, reply, &inbox, report));
            // The future has gone when the send fails (a lock came first).
            let _ = result_tx.send(answer);
        })
        .map_err(|_| Error::BiometricUnavailable)?;
    Ok(PromptHandle { result, to_owner })
}

/// The owner thread: it creates the context, starts the evaluation and waits on its one
/// channel. `Cancel` invalidates the context (the prompt closes; the reply then comes with
/// `LAErrorAppCancel`); a match reads the item with the same context; any other reply is
/// the mapped error; the lockout deletes the item and gives `report` what the delete found
/// (R179), before the answer. It returns once it has an answer; the context is released with it.
fn owner(
    service: &str,
    reason: &str,
    reply: mpsc::Sender<OwnerMsg>,
    inbox: &mpsc::Receiver<OwnerMsg>,
    report: LockoutReport,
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
    wait_for_answer(
        inbox,
        // SAFETY: `ctx` is this thread's; invalidate ends its evaluation.
        || unsafe { ctx.invalidate() },
        || report(lockout_delete(&item)),
        || read(&item, &ctx),
    )
}

/// The owner's wait on its one channel (R158: no `LAContext` here, so a test drives it).
/// `Cancel` calls `invalidate` once; a reply ends the wait. The OS lockout calls `delete` first
/// (the delete and its report to the core, R179), also after a `Cancel` (R149, R158: a cancelled
/// attempt must not keep an item that the device password could bring back); then a cancelled
/// attempt ends `BiometricCancelled` and never uses a match; else a match calls `read`, and any
/// other reply is the mapped error.
fn wait_for_answer(
    inbox: &mpsc::Receiver<OwnerMsg>,
    invalidate: impl Fn(),
    delete: impl FnOnce(),
    read: impl FnOnce() -> Result<Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut cancelled = false;
    loop {
        match inbox.recv() {
            Ok(OwnerMsg::Cancel) => {
                if !cancelled {
                    cancelled = true;
                    invalidate();
                }
            }
            Ok(OwnerMsg::Reply { ok, la_error }) => {
                // R149: after the OS lockout the master password is needed, also once the
                // device password has ended the lockout: the item goes, whatever came before.
                if !ok && la_error == Some(LAError::BiometryLockout.0) {
                    delete();
                }
                // A match that came with or after the cancel is not used.
                return if cancelled {
                    Err(Error::BiometricCancelled)
                } else if ok {
                    read()
                } else {
                    Err(la_error_of(la_error))
                };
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

/// The Keychain probe of plan 1D Task 12 (Step 3) and the tests of this backend. The probe tests
/// need a build signed with the profile that authorizes the access group, so they are ignored
/// here: `apps/desktop/bundle/keychain-probe.sh` bundles this test binary, signs it as the app is
/// signed and runs them. The only item they create is the app's own `biometric-local-key` item
/// (R142), and they delete it again (a drop guard); they refuse to run unless the status is
/// exactly `NotEnrolled` (R154). The test of the owner's message order (R158) needs no keychain
/// and no `LAContext`, and runs with the other unit tests.
#[cfg(test)]
mod tests {
    use std::cell::Cell;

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
            StatusRead::Status(BiometricStatus::NotEnrolled),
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
        assert_eq!(
            status(SERVICE),
            StatusRead::Status(BiometricStatus::Enrolled),
            "no prompt"
        );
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
        assert_eq!(
            status(SERVICE),
            StatusRead::Status(BiometricStatus::NotEnrolled),
            "deleted"
        );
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
        let mut handle = open_prompt(
            SERVICE,
            "test the Touch ID item of p2pass",
            Box::new(|found| eprintln!("keychain probe: a lockout, the delete found {found:?}")),
        )
        .expect("the prompt opens");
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
        assert_ne!(
            status(SERVICE),
            StatusRead::Status(BiometricStatus::Enrolled)
        );
    }

    /// The owner's wait (R158) with its message order, and what it called.
    fn wait(messages: &[OwnerMsg]) -> (Result<Zeroizing<Vec<u8>>>, usize, usize, usize) {
        let (tx, inbox) = mpsc::channel();
        for message in messages {
            let message = match message {
                OwnerMsg::Cancel => OwnerMsg::Cancel,
                OwnerMsg::Reply { ok, la_error } => OwnerMsg::Reply {
                    ok: *ok,
                    la_error: *la_error,
                },
            };
            tx.send(message).expect("the inbox is open");
        }
        let (invalidated, deleted, read) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let answer = wait_for_answer(
            &inbox,
            || invalidated.set(invalidated.get() + 1),
            || deleted.set(deleted.get() + 1),
            || {
                read.set(read.get() + 1);
                Ok(Zeroizing::new(b"payload".to_vec()))
            },
        );
        (answer, invalidated.get(), deleted.get(), read.get())
    }

    const LOCKOUT: Option<isize> = Some(LAError::BiometryLockout.0);

    /// R149, R158: a lockout reply deletes the item, also after a Cancel (the cancelled attempt
    /// still ends `BiometricCancelled`); a match after a Cancel is never read; other replies
    /// delete nothing.
    #[test]
    fn a_lockout_reply_deletes_the_item_also_after_a_cancel() {
        let lockout = OwnerMsg::Reply {
            ok: false,
            la_error: LOCKOUT,
        };
        let (answer, invalidated, deleted, read) = wait(&[OwnerMsg::Cancel, lockout]);
        assert!(matches!(answer, Err(Error::BiometricCancelled)));
        assert_eq!(
            (invalidated, deleted, read),
            (1, 1, 0),
            "cancel, then the lockout"
        );

        let lockout = OwnerMsg::Reply {
            ok: false,
            la_error: LOCKOUT,
        };
        let (answer, invalidated, deleted, read) = wait(&[lockout]);
        assert!(matches!(answer, Err(Error::BiometricInvalidated)));
        assert_eq!((invalidated, deleted, read), (0, 1, 0), "the lockout alone");

        let matched = OwnerMsg::Reply {
            ok: true,
            la_error: None,
        };
        let (answer, invalidated, deleted, read) = wait(&[OwnerMsg::Cancel, matched]);
        assert!(matches!(answer, Err(Error::BiometricCancelled)));
        assert_eq!(
            (invalidated, deleted, read),
            (1, 0, 0),
            "cancel, then a match"
        );

        let matched = OwnerMsg::Reply {
            ok: true,
            la_error: None,
        };
        let (answer, _, deleted, read) = wait(&[matched]);
        assert_eq!(&answer.expect("the payload")[..], b"payload");
        assert_eq!((deleted, read), (0, 1), "a match");

        let user_cancel = OwnerMsg::Reply {
            ok: false,
            la_error: Some(LAError::UserCancel.0),
        };
        let (answer, _, deleted, _) = wait(&[user_cancel]);
        assert!(matches!(answer, Err(Error::BiometricCancelled)));
        assert_eq!(deleted, 0, "Cancel in the prompt keeps the item");
    }
}
