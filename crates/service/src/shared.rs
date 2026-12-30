//! State shared by the capture threads, the worker and the tray connection.

use std::{
    collections::{BTreeSet, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
    time::SystemTime,
};

use sift_core::{
    config::{Config, Policy},
    flow::{Strategy, Verdict},
    protocol::Network,
};

use crate::probe::OwnPorts;

const MAX_LOG: u64 = 512 * 1024;
const MAX_UNSOLVED: usize = 100;

struct Rules {
    policy: Policy,
    network: Network,
    /// Listed hosts that turned out to work only when left alone.
    exempt: HashSet<String>,
    /// Hosts that no strategy could help.
    unsolved: BTreeSet<String>,
}

pub struct Shared {
    /// Directory of the executable; only administrators can write to it.
    pub dir: PathBuf,
    pub own_ports: OwnPorts,
    config: Mutex<Config>,
    rules: RwLock<Rules>,
    problem: Mutex<Option<String>>,
    log: Mutex<()>,
}

impl Shared {
    pub fn load(dir: &Path) -> Shared {
        let config = fs::read_to_string(Self::config_path(dir))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let rules = Rules {
            policy: Policy::new(&config),
            network: Network::Checking,
            exempt: HashSet::new(),
            unsolved: BTreeSet::new(),
        };
        Shared {
            dir: dir.to_path_buf(),
            own_ports: OwnPorts::default(),
            config: Mutex::new(config),
            rules: RwLock::new(rules),
            problem: Mutex::default(),
            log: Mutex::default(),
        }
    }

    fn config_path(dir: &Path) -> PathBuf {
        dir.join("data").join("config.json")
    }

    pub fn config(&self) -> Config {
        self.config.lock().unwrap().clone()
    }

    /// Changes the settings, saves them and refreshes the policy.
    pub fn update(&self, change: impl FnOnce(&mut Config)) {
        let mut config = self.config.lock().unwrap();
        change(&mut config);
        self.rules.write().unwrap().policy = Policy::new(&config);
        let path = Self::config_path(&self.dir);
        let temporary = path.with_extension("tmp");
        let text = serde_json::to_string_pretty(&*config).expect("config serializes");
        let saved = fs::create_dir_all(path.parent().expect("has parent"))
            .and_then(|()| fs::write(&temporary, text))
            .and_then(|()| fs::rename(&temporary, &path));
        drop(config);
        if let Err(e) = saved {
            self.log(&format!("config not saved: {e}"));
        }
    }

    pub fn verdict(&self, host: &str) -> Verdict {
        let rules = self.rules.read().unwrap();
        if rules.exempt.contains(host) {
            return Verdict::Watch;
        }
        rules.policy.verdict(host)
    }

    pub fn is_protected(&self, host: &str) -> bool {
        self.rules.read().unwrap().policy.is_protected(host)
    }

    pub fn network(&self) -> Network {
        self.rules.read().unwrap().network
    }

    pub fn unsolved(&self) -> Vec<String> {
        self.rules.read().unwrap().unsolved.iter().cloned().collect()
    }

    /// What was true on another network need not hold on this one.
    pub fn set_network(&self, network: Network) {
        let mut rules = self.rules.write().unwrap();
        rules.network = network;
        rules.exempt.clear();
        rules.unsolved.clear();
    }

    pub fn give_up(&self, host: &str) {
        let mut rules = self.rules.write().unwrap();
        if rules.unsolved.len() < MAX_UNSOLVED {
            rules.unsolved.insert(host.to_string());
        }
    }

    pub fn learn(&self, host: &str, strategy: Strategy) {
        {
            let mut rules = self.rules.write().unwrap();
            rules.exempt.remove(host);
            rules.unsolved.remove(host);
        }
        self.update(|c| {
            c.learned.insert(host.to_string(), strategy);
            c.preferred = strategy;
        });
    }

    /// The host works untouched, so stop rewriting it.
    pub fn unlearn(&self, host: &str) {
        {
            let mut rules = self.rules.write().unwrap();
            rules.exempt.insert(host.to_string());
            rules.unsolved.remove(host);
        }
        if self.config().learned.contains_key(host) {
            self.update(|c| {
                c.learned.remove(host);
            });
        }
    }

    pub fn problem(&self) -> Option<String> {
        self.problem.lock().unwrap().clone()
    }

    pub fn set_problem(&self, problem: Option<String>) {
        if let Some(p) = &problem {
            self.log(p);
        }
        *self.problem.lock().unwrap() = problem;
    }

    pub fn set_problem_quietly(&self, problem: Option<String>) {
        *self.problem.lock().unwrap() = problem;
    }

    pub fn log(&self, message: &str) {
        let _guard = self.log.lock().unwrap();
        let path = self.dir.join("data").join("sift.log");
        if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG) {
            let _ = fs::rename(&path, path.with_extension("old.log"));
        }
        let seconds = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let _ = path.parent().map(fs::create_dir_all);
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{seconds} {message}");
        }
    }
}
