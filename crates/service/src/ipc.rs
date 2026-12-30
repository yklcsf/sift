//! Named pipe the tray app talks to. Every signed-in user may use it, so the
//! commands are limited to switches and validated domain names.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    os::windows::io::FromRawHandle,
    sync::{mpsc::Sender, Arc, Mutex},
    thread,
};

use sift_core::{
    hosts::normalize,
    protocol::{CheckResult, Request, Response, Status, MAX_MESSAGE, PIPE, VERSION},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    },
};

use crate::{
    capture::Capture,
    dns,
    probe::{self, Via},
    shared::Shared,
    worker::{counterpart, examine_site},
};

/// SYSTEM and administrators: full. Interactive users: read and write.
const ACCESS: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const INSTANCES: u32 = 8;
const MAX_SITES: usize = 500;
/// Always part of the connection check: display name and host.
const CHECKS: [(&str, &str); 3] = [
    ("İş Bankası", "www.isbank.com.tr"),
    ("BKM (ödeme doğrulama)", "goguvenliodeme.bkm.com.tr"),
    ("e-Devlet", "www.turkiye.gov.tr"),
];
/// How many of the user's own sites the check opens as well.
const MAX_OWN_CHECKS: usize = 12;

#[derive(Clone)]
pub struct Server {
    pub shared: Arc<Shared>,
    pub capture: Arc<Mutex<Option<Capture>>>,
    pub wake: Sender<()>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

impl Server {
    /// Accepts connections until the process ends.
    pub fn run(self) {
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: NUL-terminated input; the descriptor lives as long as the process.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(ACCESS).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return self.shared.log("pipe security descriptor rejected");
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // Refuse to share the name with a pipe somebody else created first.
        let mut first = FILE_FLAG_FIRST_PIPE_INSTANCE;
        loop {
            // SAFETY: all pointers are valid for the duration of the calls.
            let pipe = unsafe {
                CreateNamedPipeW(
                    wide(PIPE).as_ptr(),
                    PIPE_ACCESS_DUPLEX | first,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    INSTANCES,
                    64 * 1024,
                    MAX_MESSAGE as u32,
                    0,
                    &attributes,
                )
            };
            if pipe == INVALID_HANDLE_VALUE {
                thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }
            first = 0;
            // SAFETY: `pipe` is a valid handle owned by this loop.
            let connected =
                unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            // SAFETY: ownership of the handle moves into the File.
            let file = unsafe { File::from_raw_handle(pipe) };
            if connected {
                let server = self.clone();
                let raw = pipe as usize;
                thread::spawn(move || server.serve(file, raw as HANDLE));
            }
        }
    }

    fn serve(&self, mut pipe: File, raw: HANDLE) {
        let mut line = String::new();
        let read = BufReader::new((&pipe).take(MAX_MESSAGE as u64)).read_line(&mut line);
        let response = match read.ok().and_then(|_| serde_json::from_str(&line).ok()) {
            Some(request) => self.answer(request),
            None => Response::Error { message: "Geçersiz istek.".into() },
        };
        if let Ok(mut text) = serde_json::to_string(&response) {
            text.push('\n');
            let _ = pipe.write_all(text.as_bytes());
        }
        // SAFETY: `pipe` still owns the handle.
        unsafe {
            FlushFileBuffers(raw);
            DisconnectNamedPipe(raw);
        }
    }

    fn answer(&self, request: Request) -> Response {
        match request {
            Request::Status => {}
            Request::SetEnabled { on } => {
                self.shared.update(|c| c.enabled = on);
                let _ = self.wake.send(());
            }
            Request::AddSite { site } => match self.add_site(&site) {
                Ok(site) => {
                    self.shared.update(|c| {
                        c.sites.insert(site.clone());
                    });
                    let shared = self.shared.clone();
                    thread::spawn(move || examine_site(&shared, &site));
                }
                Err(message) => return Response::Error { message },
            },
            Request::RemoveSite { site } => self.shared.update(|c| {
                c.sites.remove(&site);
                c.learned.remove(&site);
                c.learned.remove(&counterpart(&site));
            }),
            Request::SetEncryptedDns { on } => {
                self.shared.update(|c| c.encrypt_dns = on);
                dns::sync(&self.shared);
            }
            Request::Check => return Response::Checked { results: self.check() },
        }
        Response::Status(self.status())
    }

    fn add_site(&self, input: &str) -> Result<String, String> {
        let site = normalize(input).ok_or("Bu bir site adresine benzemiyor. Örnek: ornek.com")?;
        if self.shared.is_protected(&site) {
            return Err(format!("{site} korunan listede. Banka ve resmî sitelere hiç dokunulmaz."));
        }
        if self.shared.config().sites.len() >= MAX_SITES {
            return Err("Listeye en fazla 500 site eklenebilir.".into());
        }
        Ok(site)
    }

    fn status(&self) -> Status {
        let config = self.shared.config();
        Status {
            version: VERSION.into(),
            enabled: config.enabled,
            network: self.shared.network(),
            problem: self.shared.problem(),
            sites: config.sites.into_iter().collect(),
            learned: config.learned.into_keys().collect(),
            unsolved: self.shared.unsolved(),
            active_connections: self.capture.lock().unwrap().as_ref().map_or(0, Capture::flow_count),
            dns: dns::status(&self.shared),
        }
    }

    /// Goes through the engine exactly like a browser would.
    fn check(&self) -> Vec<CheckResult> {
        let config = self.shared.config();
        let own = config.sites.iter().chain(config.learned.keys());
        let own: BTreeSet<&str> = own.map(|host| host.strip_prefix("www.").unwrap_or(host)).collect();
        let fixed = CHECKS.map(|(name, host)| (name.to_string(), host.to_string()));
        let own = own.into_iter().take(MAX_OWN_CHECKS).map(|host| (host.to_string(), host.to_string()));
        thread::scope(|scope| {
            let start = |(name, host): (String, String)| {
                scope.spawn(move || {
                    let result = probe::handshake(&host, Via::Engine);
                    CheckResult {
                        name,
                        host,
                        ok: result.is_ok(),
                        millis: result.map_or(0, |d| d.as_millis() as u64),
                        detail: result.map_or_else(|f| f.text(), |_| "Açılıyor").into(),
                    }
                })
            };
            let jobs: Vec<_> = fixed.into_iter().chain(own).map(start).collect();
            jobs.into_iter().filter_map(|j| j.join().ok()).collect()
        })
    }
}
