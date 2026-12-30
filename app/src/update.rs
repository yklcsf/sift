//! Looks for a newer release once a day. It only asks GitHub for the number of
//! the latest version; downloading and installing is up to the user.

use std::{sync::Mutex, thread, time::Duration};

use serde::Deserialize;
use sift_core::protocol::VERSION;
use tauri::{AppHandle, Manager};
use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};

use crate::tray;

const LATEST: &str = "https://api.github.com/repos/yklcsf/sift/releases/latest";
const DOWNLOADS: &str = "https://github.com/yklcsf/sift/releases/download";
/// Gives the network time to come up after sign-in.
const FIRST_CHECK: Duration = Duration::from_secs(30);
const NEXT_CHECK: Duration = Duration::from_secs(24 * 3600);
const RETRY: Duration = Duration::from_secs(3600);
const TIMEOUT: Duration = Duration::from_secs(20);

/// Year, release and fix, as in 27.1 or 27.1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u16, u16, u16);

impl Version {
    fn parse(text: &str) -> Option<Self> {
        let numbers: Vec<u16> =
            text.strip_prefix('v').unwrap_or(text).split('.').map(|n| n.parse().ok()).collect::<Option<_>>()?;
        match numbers[..] {
            [year, release] => Some(Self(year, release, 0)),
            [year, release, fix] => Some(Self(year, release, fix)),
            _ => None,
        }
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}.{}", self.0, self.1)?;
        if self.2 > 0 {
            write!(f, ".{}", self.2)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Found(Mutex<Option<Version>>);

#[derive(Deserialize)]
struct Release {
    tag_name: String,
}

// The service uses the same provider; a second one would only add size.
#[allow(deprecated)]
fn latest() -> Option<Version> {
    // Fails only when it is already set.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent =
        ureq::Agent::config_builder().user_agent("Sift").timeout_global(Some(TIMEOUT)).build().into();
    let answer = agent.get(LATEST).call().ok()?.body_mut().read_to_string().ok()?;
    let release: Release = serde_json::from_str(&answer).ok()?;
    Version::parse(&release.tag_name)
}

pub fn watch(app: &AppHandle) {
    app.manage(Found::default());
    let app = app.clone();
    thread::spawn(move || {
        thread::sleep(FIRST_CHECK);
        loop {
            let latest = latest();
            if let Some(version) = latest.filter(|v| Version::parse(VERSION).is_some_and(|own| *v > own)) {
                *app.state::<Found>().0.lock().unwrap() = Some(version);
                tray::show_update(&app, version);
            }
            thread::sleep(if latest.is_some() { NEXT_CHECK } else { RETRY });
        }
    });
}

/// The newer version, once one has been found.
pub fn found(app: &AppHandle) -> Option<Version> {
    *app.try_state::<Found>()?.0.lock().unwrap()
}

fn download_address(version: Version) -> String {
    format!("{DOWNLOADS}/v{version}/sift-{version}-setup.exe")
}

/// Hands the installer's address to the user's browser.
pub fn download(app: &AppHandle) {
    let Some(version) = found(app) else { return };
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, address) = (wide("open"), wide(&download_address(version)));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            address.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn reads_and_writes_versions() {
        for (text, shown) in [("v27.1", "27.1"), ("27.1.0", "27.1"), ("v27.1.2", "27.1.2"), ("v28.10", "28.10")] {
            assert_eq!(version(text).to_string(), shown);
        }
        for bad in ["", "v", "27", "27.x", "27.1.2.3", "27.1/../x", "27.-1"] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        assert!(Version::parse(VERSION).is_some());
    }

    #[test]
    fn orders_versions_by_number() {
        assert!(version("27.10") > version("27.9.3"));
        assert!(version("28.1") > version("27.12"));
        assert!(version("27.1.1") > version("27.1"));
        assert_eq!(version("v27.1"), version("27.1.0"));
    }

    #[test]
    fn builds_the_download_address() {
        assert_eq!(
            download_address(version("v27.1")),
            "https://github.com/yklcsf/sift/releases/download/v27.1/sift-27.1-setup.exe"
        );
    }

    #[test]
    #[ignore = "needs the internet"]
    fn finds_the_latest_release() {
        assert!(latest().unwrap() >= version("27.1"));
    }
}
