//! Persistent settings and the policy derived from them.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    flow::{Strategy, Verdict},
    hosts::HostSet,
};

const PROTECTED: &str = include_str!("../lists/protected.txt");

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    /// Added by the user; covers subdomains.
    pub sites: BTreeSet<String>,
    /// Proven by a probe to need help; exact host names only.
    pub learned: BTreeMap<String, Strategy>,
    /// What helped last; tried first from then on.
    pub preferred: Strategy,
    /// Whether DNS queries should be encrypted.
    pub encrypt_dns: bool,
    /// DNS servers whose encryption Sift switched on.
    pub encrypted_dns: BTreeSet<String>,
    /// Adapters whose DNS servers Sift replaced, by adapter id.
    pub replaced_dns: BTreeMap<String, PreviousDns>,
}

/// Manually set servers from before, comma separated; empty means automatic.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousDns {
    pub v4: String,
    /// `None` when the IPv6 setting was left alone.
    pub v6: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            enabled: true,
            sites: BTreeSet::new(),
            learned: BTreeMap::new(),
            preferred: Strategy::RecordFirstByte,
            encrypt_dns: true,
            encrypted_dns: BTreeSet::new(),
            replaced_dns: BTreeMap::new(),
        }
    }
}

pub struct Policy {
    protected: HostSet,
    sites: HostSet,
    learned: BTreeMap<String, Strategy>,
    preferred: Strategy,
}

impl Policy {
    pub fn new(config: &Config) -> Policy {
        Policy {
            protected: HostSet::parse(PROTECTED),
            sites: config.sites.iter().collect(),
            learned: config.learned.clone(),
            preferred: config.preferred,
        }
    }

    pub fn is_protected(&self, host: &str) -> bool {
        self.protected.covers(host)
    }

    pub fn verdict(&self, host: &str) -> Verdict {
        if self.is_protected(host) {
            Verdict::Leave
        } else if let Some(&strategy) = self.learned.get(host) {
            Verdict::Rewrite(strategy)
        } else if self.sites.covers(host) {
            Verdict::Rewrite(self.preferred)
        } else {
            Verdict::Watch
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banks_win_over_every_other_list() {
        let mut c = Config::default();
        c.sites.insert("isbank.com.tr".into());
        c.learned.insert("goguvenliodeme.bkm.com.tr".into(), Strategy::RecordName);
        let p = Policy::new(&c);
        for host in ["www.isbank.com.tr", "guvenliodeme.isbank.com.tr", "goguvenliodeme.bkm.com.tr", "x.bank.tr"] {
            assert_eq!(p.verdict(host), Verdict::Leave, "{host}");
        }
    }

    #[test]
    fn unknown_hosts_are_only_watched() {
        let p = Policy::new(&Config::default());
        assert_eq!(p.verdict("acs.some-payment-provider.example"), Verdict::Watch);
    }

    #[test]
    fn learned_strategy_beats_the_preferred_one() {
        let mut c = Config { preferred: Strategy::RecordNameSegments, ..Config::default() };
        c.sites.insert("site.example".into());
        c.learned.insert("cdn.site.example".into(), Strategy::RecordName);
        let p = Policy::new(&c);
        assert_eq!(p.verdict("cdn.site.example"), Verdict::Rewrite(Strategy::RecordName));
        assert_eq!(p.verdict("www.site.example"), Verdict::Rewrite(Strategy::RecordNameSegments));
        assert_eq!(p.verdict("other.example"), Verdict::Watch);
    }

    #[test]
    fn protected_list_holds_only_clean_domains() {
        for line in PROTECTED.lines().map(|l| l.split('#').next().unwrap().trim()).filter(|l| !l.is_empty()) {
            assert!(line.is_ascii() && !line.contains([' ', '/']) && !line.starts_with('.'), "{line}");
        }
    }

    #[test]
    fn missing_fields_fall_back_to_defaults() {
        assert_eq!(serde_json::from_str::<Config>("{}").unwrap(), Config::default());
    }
}
