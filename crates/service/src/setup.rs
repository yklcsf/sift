//! Registers and removes the Windows service.

use std::{
    ffi::OsStr,
    thread,
    time::{Duration, Instant},
};

use sift_core::protocol::SERVICE;
use windows_service::{
    service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
        ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
    Result,
};

use crate::{dns, program_dir, shared::Shared};

const DRIVER: &str = "WinDivert";
const STOP_TIME: Duration = Duration::from_secs(45);

fn stop_and_wait(service: &Service) -> Result<()> {
    if service.query_status()?.current_state != ServiceState::Stopped {
        let _ = service.stop();
        let start = Instant::now();
        while service.query_status()?.current_state != ServiceState::Stopped && start.elapsed() < STOP_TIME {
            thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(())
}

pub fn install() -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE.into(),
        display_name: "Sift".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: program_dir().join("sift-service.exe"),
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let access = ServiceAccess::ALL_ACCESS;
    let service = match manager.open_service(SERVICE, access) {
        Ok(existing) => {
            stop_and_wait(&existing)?;
            existing.change_config(&info)?;
            existing
        }
        Err(_) => manager.create_service(&info, access)?,
    };
    service
        .set_description("Bağlantısı yarıda kesilen sitelerin açılmasını sağlar. Banka ve resmî sitelere dokunmaz.")?;
    let restart =
        |seconds| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(seconds) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5), restart(30), restart(300)]),
    })?;
    service.start::<&OsStr>(&[])
}

pub fn uninstall() -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    if let Ok(service) = manager.open_service(SERVICE, ServiceAccess::ALL_ACCESS) {
        stop_and_wait(&service)?;
        service.delete()?;
    }
    dns::restore_all(&Shared::load(&program_dir()));
    remove_own_driver(&manager);
    Ok(())
}

/// Unloads the driver only if it was loaded from our directory, so other
/// programs that use WinDivert keep working.
fn remove_own_driver(manager: &ServiceManager) {
    let Ok(driver) =
        manager.open_service(DRIVER, ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)
    else {
        return;
    };
    let ours = program_dir().to_string_lossy().to_lowercase();
    let is_ours =
        driver.query_config().is_ok_and(|c| c.executable_path.to_string_lossy().to_lowercase().contains(&ours));
    if is_ours {
        let _ = stop_and_wait(&driver);
    }
}
