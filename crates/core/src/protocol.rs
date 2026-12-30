//! Messages between the tray app and the service: one JSON object per line.

use serde::{Deserialize, Serialize};

pub const PIPE: &str = r"\\.\pipe\sift";
pub const SERVICE: &str = "Sift";
pub const MAX_MESSAGE: usize = 4096;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version as shown to people: 27.1.0 is called 27.1.
pub fn display_version(version: &str) -> &str {
    version.strip_suffix(".0").unwrap_or(version)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Network {
    Checking,
    Online,
    Offline,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "cmd")]
pub enum Request {
    Status,
    SetEnabled {
        on: bool,
    },
    AddSite {
        site: String,
    },
    RemoveSite {
        site: String,
    },
    SetEncryptedDns {
        on: bool,
    },
    /// Opens real connections through the running engine.
    Check,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Response {
    Status(Status),
    Checked { results: Vec<CheckResult> },
    Error { message: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub enabled: bool,
    pub network: Network,
    /// Why the engine is not running, if it should be.
    pub problem: Option<String>,
    pub sites: Vec<String>,
    pub learned: Vec<String>,
    /// Hosts that stayed out of reach with every strategy.
    pub unsolved: Vec<String>,
    pub active_connections: usize,
    pub dns: Dns,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Dns {
    /// What the user asked for.
    pub wanted: bool,
    pub encrypted: bool,
    /// Who answers the queries, if known.
    pub provider: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub host: String,
    pub ok: bool,
    pub millis: u64,
    pub detail: String,
}
