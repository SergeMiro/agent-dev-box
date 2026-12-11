//! Domain types shared by every Agent Dev Box crate.
//!
//! The core knows nothing about stacks (npm, Cargo, pip): that knowledge lives in modules.

pub mod finding;
pub mod module;
pub mod version;

pub use finding::*;
pub use module::*;

/// Exit codes of the gate and of every CLI command.
pub mod exit {
    /// Clean: nothing blocks.
    pub const CLEAN: i32 = 0;
    /// Open findings block the gate.
    pub const FINDINGS: i32 = 1;
    /// The command itself failed to run.
    pub const ERROR: i32 = 2;
    /// A human has to decide.
    pub const HUMAN: i32 = 3;
}

/// Current time as RFC 3339 (UTC, seconds).
pub fn now() -> String {
    jiff::Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Today as YYYY-MM-DD (UTC).
pub fn today() -> String {
    jiff::Timestamp::now().strftime("%Y-%m-%d").to_string()
}

/// Hex SHA-256 of bytes.
/// Whole days between an RFC 3339 timestamp and now (None if it does not parse).
pub fn age_days(rfc3339: &str) -> Option<i64> {
    let t: jiff::Timestamp = rfc3339.parse().ok()?;
    Some((jiff::Timestamp::now().as_second() - t.as_second()) / 86_400)
}

/// RFC 3339 timestamp `days` ago.
pub fn days_ago(days: i64) -> String {
    jiff::Timestamp::from_second(jiff::Timestamp::now().as_second() - days * 86_400)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}
