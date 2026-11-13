//! `p2pass-headless status`: the sync health of every vault, and the exit rule of design §4.4.

use std::fmt::Write as _;
use std::io::Write as _;

use crate::client;
use crate::paths::Paths;
use crate::proto::{Reply, Request, StatusReport};
use p2pass_core::not_ahead;

const HOUR_MS: u64 = 3_600_000;

/// The `status` exit rule (design §4.4): a failure for a node with no vault (ruling R13), for a
/// `Paused` vault, for a vault with a forked author, and for a vault where no other member has a
/// `received_all_at` within `max_age_ms` of `report.now` (a vault with no other member
/// included). One line per failure.
pub fn verdict(report: &StatusReport, max_age_ms: u64) -> Result<(), Vec<String>> {
    let mut failures = Vec::new();
    if report.vaults.is_empty() {
        failures.push("no vault to back up yet".to_owned());
    }
    for v in &report.vaults {
        if v.status == "Paused" {
            failures.push(format!(
                "vault {}: sync is paused: a member is reachable only through a relay; allow relayed sync on both devices",
                v.vault
            ));
        }
        if v.forked {
            failures.push(format!("vault {}: a forked device was detected", v.vault));
        }
        // Every time comes from this node's clock. A little after `now` is clock noise; far
        // after `now`, the clock stepped back, and the time proves nothing.
        let fresh =
            |at: u64| not_ahead(at, report.now) && report.now.saturating_sub(at) <= max_age_ms;
        if v.members.is_empty() {
            failures.push(format!("vault {}: no other member device", v.vault));
        } else if !v
            .members
            .iter()
            .any(|m| m.received_all_at.is_some_and(fresh))
        {
            let hours = max_age_ms / HOUR_MS;
            failures.push(format!(
                "vault {}: no member device synced with this node in the last {hours} hour{}",
                v.vault,
                if hours == 1 { "" } else { "s" }
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

/// A UTC time as RFC 3339 (`2026-11-11T08:30:00Z`), from wall ms since the UNIX epoch.
pub fn rfc3339(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant's
/// `civil_from_days`, for days on or after the epoch).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// One line of text from another device: control characters (tabs, line breaks) become spaces.
pub fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn when(at: Option<u64>) -> String {
    at.map_or_else(|| "never".to_owned(), rfc3339)
}

/// The report as `status` prints it: the device line, then one block per vault.
pub fn render(report: &StatusReport) -> String {
    let mut out = format!(
        "device {} {}\n",
        report.device_id,
        one_line(&report.device_name)
    );
    for v in &report.vaults {
        let _ = writeln!(
            out,
            "vault {} {} members {} records {} fingerprint {}",
            v.vault, v.status, v.member_count, v.record_count, v.fingerprint
        );
        for m in &v.members {
            let who = m.name.as_deref().map_or_else(|| m.peer.clone(), one_line);
            let _ = writeln!(
                out,
                "  {who} last received all {}, has all of ours {}",
                when(m.received_all_at),
                when(m.peer_has_all_at)
            );
        }
    }
    out
}

/// Asks the service for its report (10 s at most), prints it on stdout and each failure of
/// [`verdict`] on stderr. True when there is no failure.
pub async fn status(paths: &Paths, max_age_hours: u64) -> anyhow::Result<bool> {
    // One 10 s deadline for the connect and the answer (design §4.4 `status`).
    let report = match client::request(paths, &Request::Status).await? {
        Some(Reply::Status(report)) => report,
        None => {
            eprintln!("p2pass-headless: the service does not answer");
            return Ok(false);
        }
        Some(other) => return Err(client::unexpected(other)),
    };
    std::io::stdout().write_all(render(&report).as_bytes())?;
    match verdict(&report, max_age_hours.saturating_mul(HOUR_MS)) {
        Ok(()) => Ok(true),
        Err(failures) => {
            for line in failures {
                eprintln!("p2pass-headless: {line}");
            }
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{MemberReport, VaultReport};

    const HOUR: u64 = 3_600_000;
    const NOW: u64 = 1_000 * HOUR;

    fn member(received_all_at: Option<u64>) -> MemberReport {
        MemberReport {
            peer: "cc".repeat(32),
            name: Some("laptop".into()),
            received_all_at,
            peer_has_all_at: None,
        }
    }

    fn vault(n: u8, status: &str, forked: bool, members: Vec<MemberReport>) -> VaultReport {
        VaultReport {
            vault: format!("{n:02x}").repeat(32),
            status: status.into(),
            forked,
            member_count: members.len() + 1,
            record_count: 3,
            fingerprint: "3f9a1c07".into(),
            members,
        }
    }

    fn report(vaults: Vec<VaultReport>) -> StatusReport {
        StatusReport {
            device_id: "aa".repeat(32),
            device_name: "node".into(),
            now: NOW,
            vaults,
        }
    }

    fn failures(r: &StatusReport) -> Vec<String> {
        verdict(r, 24 * HOUR).unwrap_err()
    }

    #[test]
    fn vault_line_has_the_fingerprint() {
        let r = report(vec![vault(1, "InSync", false, vec![member(Some(NOW))])]);
        let line = render(&r).lines().nth(1).unwrap().to_owned();
        assert_eq!(
            line,
            format!(
                "vault {} InSync members 2 records 3 fingerprint 3f9a1c07",
                "01".repeat(32)
            )
        );
    }

    #[test]
    fn verdict_ok_when_every_vault_received_all_recently() {
        let r = report(vec![
            vault(1, "InSync", false, vec![member(Some(NOW - HOUR))]),
            // One fresh member is enough; exactly the max age still counts.
            vault(
                2,
                "NoPeers",
                false,
                vec![member(None), member(Some(NOW - 24 * HOUR)), member(Some(1))],
            ),
            // Every time comes from this node's clock; a few minutes after `now` is clock
            // noise and still counts.
            vault(3, "Syncing", false, vec![member(Some(NOW + 5 * 60_000))]),
        ]);
        assert_eq!(verdict(&r, 24 * HOUR), Ok(()));
    }

    #[test]
    fn verdict_fails_when_there_is_no_vault() {
        let lines = failures(&report(vec![]));
        assert_eq!(lines, ["no vault to back up yet"]);
    }

    #[test]
    fn verdict_treats_a_time_far_after_now_as_not_fresh() {
        // The node's clock stepped back: such a time proves nothing about the last sync.
        let r = report(vec![vault(
            1,
            "InSync",
            false,
            vec![member(Some(NOW + 5 * 60_000 + 1))],
        )]);
        let lines = failures(&r);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("24 hours"), "{lines:?}");
    }

    #[test]
    fn verdict_fails_on_paused() {
        let r = report(vec![
            vault(1, "InSync", false, vec![member(Some(NOW))]),
            vault(2, "Paused", false, vec![member(Some(NOW))]),
        ]);
        let lines = failures(&r);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&"02".repeat(32)), "{lines:?}");
        assert!(lines[0].contains("paused"), "{lines:?}");
    }

    #[test]
    fn verdict_fails_on_fork() {
        let r = report(vec![vault(1, "InSync", true, vec![member(Some(NOW))])]);
        let lines = failures(&r);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&"01".repeat(32)), "{lines:?}");
        assert!(lines[0].contains("forked"), "{lines:?}");
    }

    #[test]
    fn verdict_fails_when_no_member_received_all_within_max_age() {
        let r = report(vec![vault(
            1,
            "InSync",
            false,
            vec![member(None), member(Some(NOW - 24 * HOUR - 1))],
        )]);
        let lines = failures(&r);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&"01".repeat(32)), "{lines:?}");
        assert!(lines[0].contains("24 hours"), "{lines:?}");
        // A longer max age accepts the same report.
        assert_eq!(verdict(&r, 25 * HOUR), Ok(()));
    }

    #[test]
    fn verdict_fails_on_a_vault_with_no_other_member() {
        let r = report(vec![vault(1, "NoPeers", false, vec![])]);
        let lines = failures(&r);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("no other member"), "{lines:?}");
    }

    #[test]
    fn verdict_gives_one_line_per_failure() {
        let r = report(vec![
            vault(1, "Paused", true, vec![member(None)]),
            vault(2, "InSync", false, vec![member(Some(NOW))]),
        ]);
        assert_eq!(failures(&r).len(), 3);
    }

    #[test]
    fn rfc3339_formats_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400_999), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_793_349_845_000), "2026-10-30T08:44:05Z");
        assert_eq!(rfc3339(4_107_542_399_000), "2100-02-28T23:59:59Z");
    }

    #[test]
    fn report_prints_one_block_per_vault() {
        let mut r = report(vec![
            vault(1, "InSync", false, vec![]),
            vault(2, "NoPeers", false, vec![]),
        ]);
        r.device_name = "node\nfake line".into();
        r.vaults[0].members = vec![
            MemberReport {
                peer: "cc".repeat(32),
                name: Some("laptop\tA".into()),
                received_all_at: Some(951_782_400_000),
                peer_has_all_at: None,
            },
            MemberReport {
                peer: "dd".repeat(32),
                name: None,
                received_all_at: None,
                peer_has_all_at: Some(0),
            },
        ];
        r.vaults[0].member_count = 3;
        let expected = format!(
            "device {aa} node fake line\n\
             vault {v1} InSync members 3 records 3 fingerprint 3f9a1c07\n  \
             laptop A last received all 2000-02-29T00:00:00Z, has all of ours never\n  \
             {dd} last received all never, has all of ours 1970-01-01T00:00:00Z\n\
             vault {v2} NoPeers members 1 records 3 fingerprint 3f9a1c07\n",
            aa = "aa".repeat(32),
            v1 = "01".repeat(32),
            v2 = "02".repeat(32),
            dd = "dd".repeat(32),
        );
        assert_eq!(render(&r), expected);
    }
}
