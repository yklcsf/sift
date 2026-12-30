//! Sift's Windows service.
//!
//! `install` / `uninstall` need administrator rights; `console` runs the same
//! engine in a terminal for development.

mod capture;
mod divert;
mod dns;
mod ipc;
mod probe;
mod setup;
mod shared;
mod worker;

use std::{
    ffi::OsString,
    path::PathBuf,
    process::ExitCode,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};

use sift_core::protocol::{SERVICE, VERSION};
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType},
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

define_windows_service!(service_entry, service_main);

pub fn program_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("own path");
    exe.parent().expect("exe has a directory").to_path_buf()
}

struct Running {
    stop: Arc<AtomicBool>,
    wake: mpsc::Sender<()>,
    worker: thread::JoinHandle<()>,
}

impl Running {
    fn start() -> Running {
        let shared = Arc::new(shared::Shared::load(&program_dir()));
        shared.log(&format!("starting {VERSION}"));
        let capture = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let (wake, woken) = mpsc::channel();
        let server = ipc::Server { shared: shared.clone(), capture: capture.clone(), wake: wake.clone() };
        thread::spawn(move || server.run());
        let worker = worker::Worker { shared, capture, stop: stop.clone(), wake: woken };
        Running { stop, wake, worker: thread::spawn(move || worker.run()) }
    }

    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.wake.send(());
        let _ = self.worker.join();
    }
}

fn service_main(_: Vec<OsString>) {
    let (sender, receiver) = mpsc::channel();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = sender.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(SERVICE, handler) else { return };
    let report = |state, accept, wait| {
        let _ = handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        });
    };
    let running = Running::start();
    let accept = ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN;
    report(ServiceState::Running, accept, Duration::ZERO);
    let _ = receiver.recv();
    report(ServiceState::StopPending, ServiceControlAccept::empty(), Duration::from_secs(40));
    running.stop();
    report(ServiceState::Stopped, ServiceControlAccept::empty(), Duration::ZERO);
}

fn main() -> ExitCode {
    let result = match std::env::args().nth(1).as_deref() {
        None => service_dispatcher::start(SERVICE, service_entry).map_err(|e| e.to_string()),
        Some("install") => setup::install().map_err(|e| e.to_string()),
        Some("uninstall") => setup::uninstall().map_err(|e| e.to_string()),
        Some("console") => {
            let _running = Running::start();
            loop {
                thread::park();
            }
        }
        Some(other) => Err(format!("unknown command: {other}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
