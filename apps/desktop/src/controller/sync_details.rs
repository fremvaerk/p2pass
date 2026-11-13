//! Sync details (sync details design §5, §6): the "Sync details" sheet, the time text of the
//! sheet, and the saved sync times.
//!
//! The sheet (§5). "Sync details…" of a vault row opens it (`open_sync_details`; refused while
//! the vault leaves). It shows this Mac's fingerprint of the vault (`Node::fingerprint`) and, for
//! each other member device in the order of the core's member list (`Node::sync_health`), its
//! name (or the first 8 hex digits of its id) and its two "last confirmed" times: each the higher
//! of the saved time and the live time, left out when it is ahead of the core clock (a clock step
//! back), as `sync_time_text`. One read (`refresh_sync_details`) builds the whole text on the
//! blocking pool: the fingerprint, the sync health, the core clock, the saved times (a short take
//! of `Shared::state`) and the local offsets; the UI thread only stores it, and the window shows
//! that stored text. A read runs when the sheet opens, on each `SyncStatus` of its vault
//! (`Followup::SyncDetails`) and at each minute tick; the newest read applies. `NotFound` (the
//! vault is gone) closes the sheet. The sheet closes on Done and Escape (`close_sync_details`),
//! with every new session (a lock, `clear_entry_state`) and when its vault is left
//! (`window_without`).
//!
//! The saved times (§6). The controller keeps the floors of every (vault, other device): the
//! highest `received_all_at` and `peer_had_all_at` seen so far (the core's `HealthFloors`; the
//! node keeps its times in memory only). They load from `health.json` in the data directory at
//! start (`open_sync_times`), so a restart of the app keeps them. The minute tick
//! (`sync_minute_tick`, the bridge's 60 s timer) reads `node.sync_health()` on the blocking pool,
//! merges it and saves the file when a floor changed: at most one save a minute. The quit
//! sequence runs one last merge and save before the node stops (`SyncTimesSaver`). A successful
//! leave drops the vault's floors (`forget_sync_times`); review I2: every merge and the load also
//! drop the floors of each vault the device no longer holds, so a leave whose completion never
//! ran (it ended while the app quit) leaves nothing behind. The floors are not session state:
//! sync runs while locked, and a lock keeps them.
//!
//! Locks (review I1: the UI thread never waits for a file write). `Shared::state` holds the
//! floors; the UI thread takes it, and the tick's worker and the quit take it only to merge, to
//! take a snapshot (the JSON bytes and the revision) and to mark the snapshot saved. The file
//! write runs outside it, under `Shared::writer`, which only the worker and the quit take: one
//! writer at a time, from its snapshot to the end of its write, so an older snapshot never
//! replaces a newer file. A change during the write raises the revision, and the write then does
//! not mark the floors saved: the next save writes the change. The health read runs under
//! `writer` but outside `state`; a forget during the read drops that read (`Saved::forgets`), so a
//! read that still holds a left vault does not bring its floors back.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::vaults::{device_label, vault_label};
use super::{AppController, Followup, Page};
use crate::core_api::{
    self, Error, Fingerprint, Floor, HealthFloors, MemberInfo, Node, PeerId, Transport, VaultId,
    not_ahead,
};
use crate::health_store;
use crate::platform::local_offset_secs;
use crate::runtime::RtHandle;

/// The period of the minute tick (design §6): the bridge's timer.
pub const SYNC_MINUTE: Duration = Duration::from_secs(60);

/// The text of a time that is not known, or that proves nothing (design §5).
const NEVER: &str = "never";

/// English month abbreviations (design §5).
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const DAY_SECS: i64 = 86_400;

/// The two lines of a member device (design §5), each followed by its time.
const HAD_ALL: &str = "Last confirmed it had all records of this Mac: ";
const HAS_ALL: &str = "Last confirmed this Mac had all its records: ";
/// In place of the fingerprint while the first read runs, and after a read failed.
const LOADING: &str = "Loading…";
const READ_FAILED: &str = "Could not load the sync details.";

/// The open "Sync details" sheet (`UiState::sync_details`).
pub struct SyncDetailsSheet {
    pub vault: VaultId,
    /// The number of the newest read of the sheet: an older read that ends later is dropped.
    pub read: u64,
    pub shown: SyncShown,
}

/// What the sheet shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SyncShown {
    /// The first read runs.
    Loading,
    /// The last read failed.
    Failed,
    /// The text of the last read.
    Ready(SyncDetailsRead),
}

/// The text of one read of the sheet, made on the blocking pool.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncDetailsRead {
    /// `Fingerprint`'s `Display` text, and its part before the hash without the space (the window
    /// puts the gap).
    pub fingerprint: String,
    pub lead: String,
    /// The first 8 hex digits of the hash (the window draws them in the mono family).
    pub hash: String,
    pub devices: Vec<SyncDeviceRowVm>,
}

/// One other member device of the sheet: its name (or the first 8 hex digits of its id: from
/// that device, untrusted text that elides) and its two lines.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SyncDeviceRowVm {
    pub name: String,
    pub had_all: String,
    pub has_all: String,
}

/// The sheet as the window shows it ([`AppController::sync_details_vm`]).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SyncDetailsVm {
    /// The vault's name as the sidebar shows it.
    pub vault_name: String,
    /// The fingerprint text (`5 records · 3f9a1c07`), or the text of a read that runs or failed;
    /// drawn as `fingerprint_lead` (`5 records ·`) and then, after a gap, `fingerprint_hash`.
    pub fingerprint: String,
    pub fingerprint_lead: String,
    pub fingerprint_hash: String,
    pub devices: Vec<SyncDeviceRowVm>,
    /// A read found no other member: the sheet says so in place of the device list.
    pub no_devices: bool,
}

/// The higher of a saved time and a live time, each left out when it is ahead of `now` (design
/// §6, Review Focus 2: a saved time from before a clock step back does not hide a fresh lower
/// one).
fn shown_time(saved: Option<u64>, live: Option<u64>, now: u64) -> Option<u64> {
    [saved, live]
        .into_iter()
        .flatten()
        .filter(|at| not_ahead(*at, now))
        .max()
}

/// The `Display` text of `fingerprint`, its part before the hash without the space between them
/// (a trailing space has no width in a Slint text: the window puts the gap), and the hash.
fn fingerprint_parts(fingerprint: &Fingerprint) -> (String, String, String) {
    let text = fingerprint.to_string();
    let hash = fingerprint.short();
    let (lead, hash) = match text.strip_suffix(hash.as_str()) {
        Some(lead) => (lead.trim_end().to_owned(), hash),
        None => (text.clone(), String::new()),
    };
    (text, lead, hash)
}

/// One read of the sheet of `vault` (on the blocking pool: it reads the store). The core clock is
/// read after the health, as in `merge_and_save`, so that no live time is after it. A vault that
/// the health does not list is `NotFound`.
fn read_sheet<T: Transport>(
    node: &Node<T>,
    shared: &Shared,
    vault: VaultId,
) -> core_api::Result<SyncDetailsRead> {
    let fingerprint = node.fingerprint(vault)?;
    let health = node.sync_health()?;
    let now = node.core().now_ms();
    let members = health
        .into_iter()
        .find(|v| v.vault == vault)
        .ok_or(Error::NotFound)?
        .members;
    let floors: Vec<Floor> = {
        let saved = lock(&shared.state);
        members
            .iter()
            .map(|m| saved.floors.get(vault, m.peer))
            .collect()
    };
    let text = |saved, live| sync_time_text(shown_time(saved, live, now), now, local_offset_secs);
    let devices = members
        .into_iter()
        .zip(floors)
        .map(|(m, floor)| SyncDeviceRowVm {
            had_all: format!(
                "{HAD_ALL}{}",
                text(floor.peer_had_all_at, m.peer_had_all_at)
            ),
            has_all: format!(
                "{HAS_ALL}{}",
                text(floor.received_all_at, m.received_all_at)
            ),
            name: device_label(&MemberInfo {
                peer: m.peer,
                name: m.name,
                is_self: false,
            }),
        })
        .collect();
    let (fingerprint, lead, hash) = fingerprint_parts(&fingerprint);
    Ok(SyncDetailsRead {
        fingerprint,
        lead,
        hash,
        devices,
    })
}

/// The text of a "last confirmed" time (design §5): `today 14:14`, `yesterday 09:02` or
/// `12 Nov 09:02` (local time, 24-hour, no year), or `never` for no time and for a time more
/// than `AHEAD_LIMIT_MS` after `now_ms` (a clock step back). `offset_at(t)` is the local offset
/// from UTC in seconds at wall time `t` (`platform::local_offset_secs`); `at_ms` and `now_ms`
/// each use their own, so a summer time change between them does not move the day. "Yesterday"
/// is the local day before the local day of `now_ms`. A time up to `AHEAD_LIMIT_MS` ahead that
/// falls on the next local day is `today` too (review I4).
pub fn sync_time_text(at_ms: Option<u64>, now_ms: u64, offset_at: impl Fn(u64) -> i32) -> String {
    let Some(at) = at_ms.filter(|at| not_ahead(*at, now_ms)) else {
        return NEVER.into();
    };
    // Local seconds since 1970-01-01 00:00 local. At most `u64::MAX / 1000`: no wrap.
    let local = |ms: u64| (ms / 1000) as i64 + i64::from(offset_at(ms));
    let (at_local, now_local) = (local(at), local(now_ms));
    let day = at_local.div_euclid(DAY_SECS);
    let secs = at_local.rem_euclid(DAY_SECS);
    let clock = format!("{:02}:{:02}", secs / 3600, secs % 3600 / 60);
    match now_local.div_euclid(DAY_SECS) - day {
        ..=0 => format!("today {clock}"),
        1 => format!("yesterday {clock}"),
        _ => {
            let (month, day_of_month) = month_and_day(day);
            format!("{day_of_month} {} {clock}", MONTHS[month - 1])
        }
    }
}

/// The month (1 to 12) and the day of the month of day `days` after 1970-01-01, in the
/// proleptic Gregorian calendar (Howard Hinnant's `civil_from_days`, without the year).
fn month_and_day(days: i64) -> (usize, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // The month from March (0) to February (11).
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    // 1 to 12: the cast does not truncate.
    (month as usize, day)
}

/// The floors and their file, shared by the controller, the minute tick's worker and the quit.
#[derive(Default)]
struct Shared {
    /// The floors. Never held during a file write or a store read.
    state: Mutex<Saved>,
    /// One file writer at a time (the tick's worker or the quit; never the UI thread), from its
    /// snapshot to the end of its write.
    writer: Mutex<()>,
    /// Test seam (`set_sync_save_gate`): runs in each write, after the snapshot and before the
    /// file write, outside `state`.
    #[cfg(feature = "test-seams")]
    save_gate: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[derive(Default)]
struct Saved {
    floors: HealthFloors,
    /// `health.json`. `None` (the tests that do not open it, the snapshot harness): the floors
    /// live in memory only, and nothing reads or writes a file.
    path: Option<PathBuf>,
    /// Goes up with each forget: a health read that a forget overtook is dropped.
    forgets: u64,
    /// Goes up with each change of the floors: a write marks the floors saved only when it wrote
    /// the snapshot of the current revision.
    revision: u64,
    /// The last save failed. A failure is logged once, until a save succeeds again.
    failing: bool,
}

/// What a write takes out of `Shared::state`: the file, its bytes and their revision.
struct Snapshot {
    path: PathBuf,
    bytes: Vec<u8>,
    revision: u64,
}

impl Saved {
    /// Drops the floors of each vault not in `held` (the vaults this device holds now).
    fn retain_vaults(&mut self, held: &[VaultId]) {
        if self.floors.retain_vaults(held) {
            self.revision += 1;
        }
    }

    /// The snapshot to write, when a floor changed since the last save (now, or in a merge whose
    /// save failed or was overtaken) and there is a file.
    fn snapshot(&self) -> Option<Snapshot> {
        let path = self.path.clone()?;
        self.floors.is_unsaved().then(|| Snapshot {
            path,
            bytes: self.floors.to_json(),
            revision: self.revision,
        })
    }

    /// The end of the write of the snapshot of `revision`.
    fn wrote(&mut self, result: Result<(), String>, revision: u64) {
        match result {
            Ok(()) => {
                self.failing = false;
                // A change during the write stays unsaved.
                if self.revision == revision {
                    self.floors.mark_saved();
                }
            }
            Err(e) => {
                if !std::mem::replace(&mut self.failing, true) {
                    eprintln!("p2pass-desktop: could not save the sync times: {e}");
                }
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The controller's part of the saved times (`AppController::sync_times`).
#[derive(Default)]
pub(super) struct SyncTimes {
    shared: Arc<Shared>,
    /// A tick's worker runs: a tick that comes meanwhile is skipped.
    running: bool,
    /// The ticks that have ended, in any session (tests settle on them).
    ticks: u64,
}

/// The controller's counters of the sheet (`AppController::sync_sheet`). Never reset.
#[derive(Default)]
pub(super) struct SheetTrack {
    /// The number of the last read started.
    serial: u64,
    /// The reads that have ended, in any session (tests settle on them).
    reads: u64,
}

/// One merge and save of the saved times, without the controller: the minute tick's worker
/// runs it, and the quit sequence runs it once more before the node stops
/// (`AppController::sync_times_saver`).
pub struct SyncTimesSaver<T: Transport> {
    node: Node<T>,
    shared: Arc<Shared>,
}

impl<T: Transport> SyncTimesSaver<T> {
    /// Reads `node.sync_health()`, drops the floors of each vault it does not list (the device
    /// no longer holds it), merges it at the core clock's time (a saved time ahead of the clock
    /// goes first, design §6) and writes the file when a floor changed. The health read reads
    /// the store and the write syncs the file: call it on the blocking pool. A failed read
    /// merges nothing, but a change from before is still saved.
    pub fn merge_and_save(&self) {
        let _writer = lock(&self.shared.writer);
        let forgets = lock(&self.shared.state).forgets;
        let health = self.node.sync_health();
        // After the read, so that no live time is after it.
        let now = self.node.core().now_ms();
        let snapshot = {
            let mut saved = lock(&self.shared.state);
            match health {
                // A leave ended during the read: the read can still hold the left vault.
                Ok(_) if saved.forgets != forgets => {}
                Ok(health) => {
                    let held: Vec<VaultId> = health.iter().map(|v| v.vault).collect();
                    saved.retain_vaults(&held);
                    if saved.floors.merge(&health, now) {
                        saved.revision += 1;
                    }
                }
                Err(e) => eprintln!("p2pass-desktop: could not read the sync health: {e}"),
            }
            saved.snapshot()
        };
        let Some(Snapshot {
            path,
            bytes,
            revision,
        }) = snapshot
        else {
            return;
        };
        #[cfg(feature = "test-seams")]
        if let Some(gate) = lock(&self.shared.save_gate).clone() {
            gate();
        }
        let result = health_store::write(&path, &bytes);
        lock(&self.shared.state).wrote(result, revision);
    }
}

impl<T: Transport> AppController<T> {
    /// Loads the saved times from `path` (design §6: `health.json` in the data directory), at
    /// start, and saves to it from now on. A missing file is no times. A file that does not load
    /// (a symlink, over 1 MiB, bad JSON) is logged once and the times start empty; the next save
    /// replaces it. A time ahead of the core clock is left out, and so are the floors of a vault
    /// this device no longer holds (review I2; `vault().ids()`, a store read: at start, before
    /// the event loop).
    pub fn open_sync_times(&mut self, path: PathBuf) {
        let now = self.node.core().now_ms();
        let floors = health_store::load(&path, now).unwrap_or_else(|e| {
            eprintln!("p2pass-desktop: the saved sync times start empty: {e}");
            HealthFloors::default()
        });
        let held = self.node.core().vault().ids();
        let mut saved = lock(&self.sync_times.shared.state);
        saved.floors = floors;
        saved.path = Some(path);
        saved.revision += 1;
        match held {
            Ok(held) => saved.retain_vaults(&held),
            // The next merge drops them.
            Err(e) => eprintln!("p2pass-desktop: could not read the vault list: {e}"),
        }
    }

    /// The minute tick (`SYNC_MINUTE`, the bridge's timer): one merge and save
    /// (`SyncTimesSaver::merge_and_save`) on the blocking pool, in any session. A tick that comes
    /// while the last one runs is skipped. An open "Sync details" sheet reads again.
    pub fn sync_minute_tick(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        // Design §5: an open "Sync details" sheet reads again (its own read, also while a merge
        // still runs).
        Self::refresh_sync_details(this, rt);
        let saver = {
            let mut c = Self::guard(this);
            if c.sync_times.running {
                return;
            }
            c.sync_times.running = true;
            c.sync_times_saver()
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || saver.merge_and_save(),
            |c| {
                c.sync_times.running = false;
                c.sync_times.ticks += 1;
                Vec::new()
            },
            |_, ()| Vec::new(),
        );
    }

    /// Test seam: `gate` runs in each write of the saved times, after its snapshot and right
    /// before the file write (R183: test builds only).
    #[cfg(feature = "test-seams")]
    pub fn set_sync_save_gate(&mut self, gate: impl Fn() + Send + Sync + 'static) {
        *lock(&self.sync_times.shared.save_gate) = Some(Arc::new(gate));
    }

    /// The minute ticks that have ended, in any session (tests).
    pub fn sync_ticks(&self) -> u64 {
        self.sync_times.ticks
    }

    /// The saved times of `peer` in `vault` (both `None` when there are none). It never waits
    /// for a file write.
    pub fn saved_sync_times(&self, vault: VaultId, peer: PeerId) -> Floor {
        lock(&self.sync_times.shared.state).floors.get(vault, peer)
    }

    /// The merge and save of the quit sequence (and of the minute tick).
    pub fn sync_times_saver(&self) -> SyncTimesSaver<T> {
        SyncTimesSaver {
            node: self.node.clone(),
            shared: Arc::clone(&self.sync_times.shared),
        }
    }

    /// `vault` was left (design §6, as the node's `HealthMap::forget`): its saved times go. The
    /// next tick saves the file without them. It never waits for a file write.
    pub(super) fn forget_sync_times(&mut self, vault: VaultId) {
        let mut saved = lock(&self.sync_times.shared.state);
        saved.forgets += 1;
        if saved.floors.forget(vault) {
            saved.revision += 1;
        }
    }

    // ------------------------------------------------------------- the "Sync details" sheet

    /// "Sync details…" of the row of `vault`: the sheet opens ("Loading…" until its first read
    /// ends) and reads. Nothing off the main window, while a sheet of it is open, or while the
    /// vault's leave runs (design §5).
    pub fn open_sync_details(this: &Arc<Mutex<Self>>, rt: &RtHandle, vault: VaultId) {
        {
            let mut c = Self::guard(this);
            if c.ui.page != Page::Main || c.ui.sync_details.is_some() || c.leaving.contains(&vault)
            {
                return;
            }
            c.ui.sync_details = Some(SyncDetailsSheet {
                vault,
                read: 0,
                shown: SyncShown::Loading,
            });
        }
        Self::refresh_sync_details(this, rt);
    }

    /// One read of the open sheet (`read_sheet`) on the blocking pool; nothing when no sheet is
    /// open. The newest read applies; an older one that ends later is dropped. The sheet keeps
    /// what it shows until the read ends.
    pub fn refresh_sync_details(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (node, shared, vault, token) = {
            let mut c = Self::guard(this);
            let c = &mut *c;
            let Some(sheet) = c.ui.sync_details.as_mut() else {
                return;
            };
            c.sync_sheet.serial += 1;
            sheet.read = c.sync_sheet.serial;
            (
                c.node.clone(),
                Arc::clone(&c.sync_times.shared),
                sheet.vault,
                sheet.read,
            )
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || read_sheet(&node, &shared, vault),
            move |c| c.sync_details_read_ended(token),
            move |c, result| c.apply_sync_details(token, result),
        );
    }

    /// The end of read `token`, in every completion (the R59 shape of Settings → Devices): it
    /// runs before the result applies and sets the failure text, which a result then replaces.
    /// So a read that ends with no result (a panic) does not leave "Loading…".
    fn sync_details_read_ended(&mut self, token: u64) -> Vec<Followup> {
        self.sync_sheet.reads += 1;
        if let Some(sheet) = self.ui.sync_details.as_mut().filter(|s| s.read == token) {
            sheet.shown = SyncShown::Failed;
        }
        Vec::new()
    }

    /// The result of read `token`, if the sheet still waits for it. `NotFound`: the vault is
    /// gone, and the sheet closes.
    fn apply_sync_details(
        &mut self,
        token: u64,
        result: core_api::Result<SyncDetailsRead>,
    ) -> Vec<Followup> {
        let Some(sheet) = self.ui.sync_details.as_mut().filter(|s| s.read == token) else {
            return Vec::new();
        };
        match result {
            Ok(read) => sheet.shown = SyncShown::Ready(read),
            Err(Error::NotFound) => self.ui.sync_details = None,
            Err(e) => {
                eprintln!("p2pass-desktop: could not read the sync details: {e}");
                sheet.shown = SyncShown::Failed;
            }
        }
        Vec::new()
    }

    /// Done, or Escape.
    pub fn close_sync_details(&mut self) {
        self.ui.sync_details = None;
    }

    /// `Followup::SyncDetails` when the open sheet shows `vault` (a sync event of the vault).
    pub(super) fn sync_details_followup(&self, vault: VaultId) -> Option<Followup> {
        self.ui
            .sync_details
            .as_ref()
            .filter(|s| s.vault == vault)
            .map(|_| Followup::SyncDetails)
    }

    /// The reads of the sheet that have ended, in any session (tests).
    pub fn sync_details_reads(&self) -> u64 {
        self.sync_sheet.reads
    }

    /// A read of the sheet has not ended (tests settle on its end: then the newest read has
    /// applied).
    pub fn sync_details_reading(&self) -> bool {
        self.sync_sheet.reads < self.sync_sheet.serial
    }

    /// The sheet as the window shows it: the stored text of the last read, and the vault's name
    /// from the sidebar. No core call.
    pub fn sync_details_vm(&self) -> Option<SyncDetailsVm> {
        let sheet = self.ui.sync_details.as_ref()?;
        let vault_name = self
            .vault_name(sheet.vault)
            .unwrap_or_else(|| vault_label(""));
        Some(match &sheet.shown {
            SyncShown::Ready(read) => SyncDetailsVm {
                vault_name,
                fingerprint: read.fingerprint.clone(),
                fingerprint_lead: read.lead.clone(),
                fingerprint_hash: read.hash.clone(),
                devices: read.devices.clone(),
                no_devices: read.devices.is_empty(),
            },
            SyncShown::Loading | SyncShown::Failed => {
                let text = if sheet.shown == SyncShown::Loading {
                    LOADING
                } else {
                    READ_FAILED
                };
                SyncDetailsVm {
                    vault_name,
                    fingerprint: text.into(),
                    fingerprint_lead: text.into(),
                    ..SyncDetailsVm::default()
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The local offset of the tests (+1 h, no change).
    fn plus_one_hour(_: u64) -> i32 {
        3600
    }

    /// 2026-11-13 08:30 local (07:30 UTC).
    const NOW: u64 = 1_794_555_000_000;
    const MIN: u64 = 60_000;

    #[test]
    fn same_local_day_is_today() {
        // 2026-11-13 08:05 local.
        assert_eq!(
            sync_time_text(Some(1_794_553_500_000), NOW, plus_one_hour),
            "today 08:05"
        );
    }

    #[test]
    fn previous_local_day_is_yesterday() {
        // 2026-11-12 23:59 local (22:59 UTC).
        assert_eq!(
            sync_time_text(Some(1_794_524_340_000), NOW, plus_one_hour),
            "yesterday 23:59"
        );
    }

    #[test]
    fn an_older_day_has_its_date_without_a_year() {
        // 2026-11-11 09:02 local.
        assert_eq!(
            sync_time_text(Some(1_794_384_120_000), NOW, plus_one_hour),
            "11 Nov 09:02"
        );
        // 2025-12-31 23:59 UTC, offset 0: an other year shows no year either.
        assert_eq!(
            sync_time_text(Some(1_767_225_540_000), NOW, |_| 0),
            "31 Dec 23:59"
        );
    }

    #[test]
    fn no_time_is_never() {
        assert_eq!(sync_time_text(None, NOW, plus_one_hour), "never");
    }

    /// A time more than 5 min after now (the clock stepped back) proves nothing.
    #[test]
    fn a_time_ahead_of_the_clock_is_never() {
        assert_eq!(
            sync_time_text(Some(NOW + 5 * MIN + 1), NOW, plus_one_hour),
            "never"
        );
        assert_eq!(
            sync_time_text(Some(NOW + 5 * MIN), NOW, plus_one_hour),
            "today 08:35"
        );
        assert_eq!(
            sync_time_text(Some(NOW + 4 * MIN), NOW, plus_one_hour),
            "today 08:34"
        );
    }

    /// A time up to 5 min ahead that falls on the next local day is `today` (review I4): now is
    /// 2026-11-13 23:58 local, `at` 2026-11-14 00:02 local.
    #[test]
    fn a_time_just_ahead_on_the_next_day_is_today() {
        let now = 1_794_610_680_000;
        let at = 1_794_610_920_000;
        assert_eq!(sync_time_text(Some(at), now, plus_one_hour), "today 00:02");
    }

    /// The end of summer time (2026-10-25 01:00 UTC, +2 h to +1 h): `at` is 00:30 local on the
    /// same day as `now` with its own offset, but 23:30 the day before with the offset of `now`.
    #[test]
    fn each_time_uses_its_own_offset() {
        const CHANGE: u64 = 1_792_890_000_000;
        let offset = |at: u64| if at < CHANGE { 7200 } else { 3600 };
        // 2026-10-25 00:30 summer time (22:30 UTC the day before).
        let at = 1_792_881_000_000;
        // 2026-10-25 08:30 winter time (07:30 UTC).
        let now = 1_792_913_400_000;
        assert_eq!(sync_time_text(Some(at), now, offset), "today 00:30");
    }

    /// Review Focus 2: the shown time is the higher of the saved and the live time, but a time
    /// ahead of the clock (a clock step back) does not count: a fresh lower time still shows.
    #[test]
    fn the_shown_time_skips_a_time_ahead_of_the_clock() {
        let ahead = NOW + 5 * MIN + 1;
        assert_eq!(shown_time(Some(ahead), Some(NOW), NOW), Some(NOW));
        assert_eq!(shown_time(Some(NOW), Some(ahead), NOW), Some(NOW));
        assert_eq!(shown_time(Some(ahead), None, NOW), None);
        assert_eq!(shown_time(Some(NOW - MIN), Some(NOW), NOW), Some(NOW));
        assert_eq!(shown_time(Some(NOW), Some(NOW - MIN), NOW), Some(NOW));
        assert_eq!(shown_time(None, None, NOW), None);
    }

    /// The fingerprint text splits at its hash: the lead, a space and the hash give the text.
    #[test]
    fn the_fingerprint_splits_at_its_hash() {
        let fingerprint = Fingerprint {
            records: 5,
            hash: [
                0x3f, 0x9a, 0x1c, 0x07, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            ],
        };
        let (text, lead, hash) = fingerprint_parts(&fingerprint);
        assert_eq!(text, "5 records \u{b7} 3f9a1c07");
        assert_eq!(
            (lead.as_str(), hash.as_str()),
            ("5 records \u{b7}", "3f9a1c07")
        );
        assert_eq!(format!("{lead} {hash}"), text);
    }

    /// A negative offset (-5 h): now is 2026-11-12 21:00 local, `at` 09:00 the same local day.
    #[test]
    fn a_negative_offset_keeps_the_local_day() {
        let now = 1_794_535_200_000;
        let at = 1_794_492_000_000;
        assert_eq!(sync_time_text(Some(at), now, |_| -5 * 3600), "today 09:00");
    }
}
