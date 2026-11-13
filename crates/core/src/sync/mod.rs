//! Vault sync (§5, ADR 0012). `session` runs the protocol of one vault on one stream; the
//! manager (plan 1B Task 5) opens the streams, exchanges `Hello` and schedules the sessions.
//! `health` holds what `Node::sync_health` reports.

pub(crate) mod floors;
pub(crate) mod health;
pub(crate) mod manager;
pub(crate) mod session;
