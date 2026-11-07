//! macOS Local Network permission (§3.1 amended, SQ32): a denial is reported as
//! `TransportEvent::LanBlocked { blocked: true }`, and a later grant as `blocked: false`.
//! Internet paths keep working either way.
//!
//! The macOS probe ([`Probe::Network`]) follows Apple TN3179 ("Local network privacy and Network
//! framework"): it starts a UDP `nw_connection` to the mDNS group `224.0.0.251:5353` (it sends
//! nothing) and reads the connection's current path. A path that is not satisfied with the
//! reason `nw_path_unsatisfied_reason_local_network_denied` means the permission is denied. The C
//! API is used without blocks: no state handler, the path is polled for up to [`PROBE_WAIT`].
//!
//! Not proven here: macOS allows local network access to command-line tools run from Apple's
//! Terminal and to their child processes (TN3179, "macOS considerations"), so a `cargo test` run
//! from Terminal cannot see a denial; a run from another app's terminal is judged by that app's
//! permission. A test run cannot show what the signed app gets: only the signed app with the
//! permission denied shows that the probe reports `Denied` there (plan 1D, Task 13). The tests
//! here check the mapping and the loop with [`Probe::Fake`]; the real probe is an ignored test.
//!
//! The transport runs the probe at bind and every [`PROBE_INTERVAL`] while mDNS is on. While the
//! last answer is "denied", it runs every [`PROBE_INTERVAL_BLOCKED`] instead, so the banner goes
//! soon after the user allows the access. This is safe: a probe sends no packet, and macOS shows
//! its Local Network prompt once per app identity (a probe while the prompt is open does not
//! show another). The cost: a probe sends no packet, but while blocked one blocking-pool thread
//! is busy for up to [`PROBE_WAIT`] (2 s) in each cycle of up to about 4 s.

use std::time::Duration;

use p2pass_core::TransportEvent;
use tokio::sync::broadcast;

/// How often the probe runs while mDNS is on.
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(60);
/// How often the probe runs while the last answer is "denied" (module doc: why this is safe).
pub(crate) const PROBE_INTERVAL_BLOCKED: Duration = Duration::from_secs(2);
/// How long one probe waits for the connection's path.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const PROBE_WAIT: Duration = Duration::from_secs(2);
/// After a change that no subscriber received (the first probe runs at bind, before core
/// subscribes to `events()`): the next probe comes after this, at most [`FAST_RETRIES`] times.
const UNDELIVERED_RETRY: Duration = Duration::from_secs(1);
const FAST_RETRIES: u32 = 60;

/// What a probe found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum LanState {
    /// No answer: no network, no path in time, or not macOS.
    Unknown,
    Allowed,
    Denied,
}

/// How the transport finds the Local Network permission.
#[derive(Clone, Debug)]
pub(crate) enum Probe {
    /// The Network framework probe (module doc).
    #[cfg(target_os = "macos")]
    Network,
    /// A fixed answer, for tests.
    #[cfg(test)]
    Fake(LanState),
    /// Answers in this order, for tests; the last one again and again.
    #[cfg(test)]
    Seq(std::sync::Arc<std::sync::Mutex<Vec<LanState>>>),
}

/// The probe used while mDNS is on; None where there is no probe (not macOS).
pub(crate) fn system_probe() -> Option<Probe> {
    #[cfg(target_os = "macos")]
    {
        Some(Probe::Network)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Runs `p` once.
pub(crate) async fn probe(p: &Probe) -> LanState {
    // `*p`: where `Probe` has no variant (not macOS, no test) the match is empty.
    match *p {
        #[cfg(target_os = "macos")]
        Probe::Network => tokio::task::spawn_blocking(|| macos::probe(PROBE_WAIT))
            .await
            .unwrap_or(LanState::Unknown),
        #[cfg(test)]
        Probe::Fake(state) => state,
        #[cfg(test)]
        Probe::Seq(ref states) => {
            let mut states = states.lock().unwrap();
            if states.len() > 1 {
                states.remove(0)
            } else {
                states.first().copied().unwrap_or(LanState::Unknown)
            }
        }
    }
}

/// The last `blocked` value sent; core starts with `false`.
#[derive(Default)]
pub(crate) struct Reported {
    blocked: bool,
}

impl Reported {
    /// The event for a probe result: only a change of `blocked`; `Unknown` changes nothing.
    pub(crate) fn on_probe(&mut self, state: LanState) -> Option<TransportEvent> {
        let blocked = match state {
            LanState::Unknown => return None,
            LanState::Allowed => false,
            LanState::Denied => true,
        };
        if blocked == self.blocked {
            return None;
        }
        self.blocked = blocked;
        Some(TransportEvent::LanBlocked { blocked })
    }

    /// The event that `on_probe` just returned reached nobody: the next probe sends it again.
    fn unsent(&mut self) {
        self.blocked = !self.blocked;
    }
}

/// Runs `p` now and then every `interval`, and sends each change. `events` has no replay, so a
/// change that no subscriber received is sent again at a later probe: while it is pending (an
/// `Unknown` result keeps it pending), the next probe comes after [`UNDELIVERED_RETRY`], for the
/// first [`FAST_RETRIES`] times. While the last answer is "denied" (sent or not), the next probe
/// comes after [`PROBE_INTERVAL_BLOCKED`] at most.
pub(crate) async fn watch(p: Probe, interval: Duration, events: broadcast::Sender<TransportEvent>) {
    let mut reported = Reported::default();
    let mut fast_retries = FAST_RETRIES;
    let mut pending = false;
    // The last answer that was not `Unknown`; it sets the cadence, also for a change that no
    // subscriber received yet.
    let mut blocked = false;
    loop {
        let state = probe(&p).await;
        tracing::debug!(?state, "local network probe");
        match state {
            LanState::Denied => blocked = true,
            LanState::Allowed => blocked = false,
            LanState::Unknown => {}
        }
        match reported.on_probe(state) {
            Some(event) => {
                pending = events.send(event).is_err();
                if pending {
                    reported.unsent();
                }
            }
            // No answer: a pending change stays pending.
            None if state == LanState::Unknown => {}
            // The state is the reported one again: nothing to send.
            None => pending = false,
        }
        let wait = if pending && fast_retries > 0 {
            fast_retries -= 1;
            interval.min(UNDELIVERED_RETRY)
        } else if blocked {
            interval.min(PROBE_INTERVAL_BLOCKED)
        } else {
            interval
        };
        tokio::time::sleep(wait).await;
    }
}

#[cfg(target_os = "macos")]
mod macos {
    //! The Network framework C API (macOS 11+ for `nw_path_get_unsatisfied_reason`).

    use std::ffi::{c_char, c_void};
    use std::time::{Duration, Instant};

    use super::LanState;

    type NwObject = *mut c_void;

    /// `nw_path_status_t`
    const PATH_STATUS_INVALID: i32 = 0;
    const PATH_STATUS_SATISFIED: i32 = 1;
    /// `nw_path_unsatisfied_reason_local_network_denied`
    const REASON_LOCAL_NETWORK_DENIED: i32 = 3;

    #[link(name = "Network", kind = "framework")]
    unsafe extern "C" {
        /// `NW_PARAMETERS_DISABLE_PROTOCOL` and `NW_PARAMETERS_DEFAULT_CONFIGURATION`: block
        /// pointers the framework exports.
        static _nw_parameters_configure_protocol_disable: *const c_void;
        static _nw_parameters_configure_protocol_default_configuration: *const c_void;
        fn nw_parameters_create_secure_udp(
            configure_dtls: *const c_void,
            configure_udp: *const c_void,
        ) -> NwObject;
        fn nw_endpoint_create_host(hostname: *const c_char, port: *const c_char) -> NwObject;
        fn nw_connection_create(endpoint: NwObject, parameters: NwObject) -> NwObject;
        fn nw_connection_set_queue(connection: NwObject, queue: *mut c_void);
        fn nw_connection_start(connection: NwObject);
        fn nw_connection_copy_current_path(connection: NwObject) -> NwObject;
        fn nw_connection_cancel(connection: NwObject);
        fn nw_path_get_status(path: NwObject) -> i32;
        fn nw_path_get_unsatisfied_reason(path: NwObject) -> i32;
        fn nw_release(object: NwObject);
    }

    // libdispatch, part of libSystem.
    unsafe extern "C" {
        fn dispatch_get_global_queue(identifier: isize, flags: usize) -> *mut c_void;
    }

    /// What one look at a path shows; None while the path is not known yet.
    fn read_path(path: NwObject) -> Option<LanState> {
        // SAFETY: `path` is a valid, retained `nw_path_t` (checked non-null by the caller).
        let (status, reason) = unsafe {
            (
                nw_path_get_status(path),
                nw_path_get_unsatisfied_reason(path),
            )
        };
        match status {
            PATH_STATUS_INVALID => None,
            PATH_STATUS_SATISFIED => Some(LanState::Allowed),
            _ if reason == REASON_LOCAL_NETWORK_DENIED => Some(LanState::Denied),
            // Unsatisfied for another reason (no network, a policy): it can still change.
            _ => None,
        }
    }

    /// Starts the connection, polls its path for up to `wait`, and cancels it.
    pub(super) fn probe(wait: Duration) -> LanState {
        // SAFETY: every object below is created here, used while it lives, and released once.
        // The C strings are NUL-terminated literals. The parameters and the endpoint are
        // retained by the connection, so they are released at once.
        unsafe {
            let parameters = nw_parameters_create_secure_udp(
                _nw_parameters_configure_protocol_disable,
                _nw_parameters_configure_protocol_default_configuration,
            );
            if parameters.is_null() {
                return LanState::Unknown;
            }
            let endpoint = nw_endpoint_create_host(c"224.0.0.251".as_ptr(), c"5353".as_ptr());
            if endpoint.is_null() {
                nw_release(parameters);
                return LanState::Unknown;
            }
            let connection = nw_connection_create(endpoint, parameters);
            nw_release(endpoint);
            nw_release(parameters);
            if connection.is_null() {
                return LanState::Unknown;
            }
            nw_connection_set_queue(connection, dispatch_get_global_queue(0, 0));
            nw_connection_start(connection);
            let start = Instant::now();
            let mut state = LanState::Unknown;
            while start.elapsed() < wait {
                let path = nw_connection_copy_current_path(connection);
                if !path.is_null() {
                    let seen = read_path(path);
                    nw_release(path);
                    if let Some(seen) = seen {
                        state = seen;
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            nw_connection_cancel(connection);
            nw_release(connection);
            state
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use p2pass_core::TransportEvent;
    use tokio::sync::broadcast;

    use super::*;

    #[tokio::test]
    async fn lan_denied_maps_to_lan_blocked_event() {
        let blocked = |b| Some(TransportEvent::LanBlocked { blocked: b });
        let mut last = Reported::default();
        assert_eq!(
            last.on_probe(probe(&Probe::Fake(LanState::Denied)).await),
            blocked(true)
        );
        assert_eq!(
            last.on_probe(probe(&Probe::Fake(LanState::Denied)).await),
            None
        );
        assert_eq!(
            last.on_probe(probe(&Probe::Fake(LanState::Unknown)).await),
            None,
            "unknown keeps the last report"
        );
        assert_eq!(
            last.on_probe(probe(&Probe::Fake(LanState::Allowed)).await),
            blocked(false)
        );
        assert_eq!(
            last.on_probe(probe(&Probe::Fake(LanState::Allowed)).await),
            None
        );
        // Core starts with "not blocked": a first Allowed or Unknown says nothing.
        let mut fresh = Reported::default();
        assert_eq!(fresh.on_probe(LanState::Allowed), None);
        assert_eq!(fresh.on_probe(LanState::Unknown), None);
    }

    /// The first probe runs at bind, before core subscribes: a change that nobody received is
    /// sent again soon (not only after the 60 s interval), and then not again.
    #[tokio::test(start_paused = true)]
    async fn a_change_nobody_received_is_sent_again() {
        let tx = broadcast::channel(8).0;
        let task = tokio::spawn(watch(
            Probe::Fake(LanState::Denied),
            Duration::from_secs(60),
            tx.clone(),
        ));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut rx = tx.subscribe();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true },
            "within the 1 s retry"
        );
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(rx.try_recv().is_err(), "sent once");
        task.abort();
    }

    /// Review (fix round 1): an `Unknown` result while a change waits for a subscriber keeps
    /// the 1 s retry (it does not fall back to the 60 s interval).
    #[tokio::test(start_paused = true)]
    async fn an_unknown_probe_keeps_the_fast_retry() {
        let tx = broadcast::channel(8).0;
        let states = vec![LanState::Denied, LanState::Unknown, LanState::Denied];
        let task = tokio::spawn(watch(
            Probe::Seq(std::sync::Arc::new(std::sync::Mutex::new(states))),
            Duration::from_secs(60),
            tx.clone(),
        ));
        // t = 0: Denied, nobody listens; t = 1 s: Unknown; t = 2 s: Denied again.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let mut rx = tx.subscribe();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true },
            "at the 1 s retry after the Unknown"
        );
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(rx.try_recv().is_err(), "sent once");
        task.abort();
    }

    /// While the last answer is "blocked", the next probe comes after 2 s: a grant is sent at
    /// the first probe that sees it, not up to 60 s later.
    #[tokio::test(start_paused = true)]
    async fn a_blocked_state_is_checked_again_after_2_s() {
        let (tx, mut rx) = broadcast::channel(8);
        let states = vec![LanState::Denied, LanState::Denied, LanState::Allowed];
        let task = tokio::spawn(watch(
            Probe::Seq(std::sync::Arc::new(std::sync::Mutex::new(states))),
            Duration::from_secs(60),
            tx,
        ));
        // t = 0: Denied (sent); t = 2 s: Denied (nothing); t = 4 s: Allowed (sent).
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true }
        );
        tokio::time::sleep(Duration::from_millis(2000)).await;
        assert!(rx.try_recv().is_err(), "the same state sends nothing");
        tokio::time::sleep(Duration::from_millis(2000)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: false },
            "at the probe 4 s after the start, not at 60 s"
        );
        task.abort();
    }

    /// While the last answer is "allowed", the next probe comes after the 60 s interval.
    #[tokio::test(start_paused = true)]
    async fn an_allowed_state_is_checked_again_after_60_s() {
        let (tx, mut rx) = broadcast::channel(8);
        let states = vec![LanState::Denied, LanState::Allowed, LanState::Denied];
        let task = tokio::spawn(watch(
            Probe::Seq(std::sync::Arc::new(std::sync::Mutex::new(states))),
            Duration::from_secs(60),
            tx,
        ));
        // t = 0: Denied; t = 2 s: Allowed; then the next probe at t = 62 s: Denied.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true }
        );
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: false }
        );
        tokio::time::sleep(Duration::from_secs(58)).await; // t = 60.5 s
        assert!(rx.try_recv().is_err(), "no probe before 62 s");
        tokio::time::sleep(Duration::from_secs(2)).await; // t = 62.5 s
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true }
        );
        task.abort();
    }

    /// A blocked change that nobody received still counts as blocked for the cadence: after the
    /// fast retries are used up, the probe keeps the 2 s cadence.
    #[tokio::test(start_paused = true)]
    async fn the_blocked_cadence_holds_after_the_undelivered_retries() {
        let tx = broadcast::channel(8).0;
        let task = tokio::spawn(watch(
            Probe::Fake(LanState::Denied),
            Duration::from_secs(60),
            tx.clone(),
        ));
        // 60 retries of 1 s with nobody listening; then the cadence is 2 s.
        tokio::time::sleep(Duration::from_secs(61)).await;
        let mut rx = tx.subscribe();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true },
            "within 2 s after the retries ended"
        );
        task.abort();
    }

    /// The probe runs at once and then every `interval`; only a change is sent.
    #[tokio::test(start_paused = true)]
    async fn probe_loop_reports_changes_only() {
        let (tx, mut rx) = broadcast::channel(8);
        let task = tokio::spawn(watch(
            Probe::Fake(LanState::Denied),
            Duration::from_secs(60),
            tx,
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            rx.try_recv().unwrap(),
            TransportEvent::LanBlocked { blocked: true }
        );
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert!(rx.try_recv().is_err(), "the same state again sends nothing");
        task.abort();
    }

    /// A Terminal run cannot show a denial: macOS allows command-line tools run from Terminal
    /// (TN3179). Run this from the signed app's test host with Local Network denied (1D).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "needs a signed app with Local Network denied"]
    async fn lan_probe_reports_denied() {
        assert_eq!(probe(&Probe::Network).await, LanState::Denied);
    }

    /// The Network framework probe runs and ends (any state). It starts a UDP connection to the
    /// mDNS group but sends nothing.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "network: uses the macOS Network framework"]
    async fn lan_probe_runs() {
        let start = std::time::Instant::now();
        let state = tokio::time::timeout(Duration::from_secs(10), probe(&Probe::Network))
            .await
            .expect("the probe ends");
        eprintln!("lan_probe_runs: {state:?} after {:?}", start.elapsed());
    }
}
