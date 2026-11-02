//! Vault sync (§5, ADR 0012). `session` runs the protocol of one vault on one stream; the
//! manager (plan 1B Task 5) opens the streams, exchanges `Hello` and schedules the sessions.

pub(crate) mod manager;
pub(crate) mod session;
