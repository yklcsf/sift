//! Sift's window and tray icon. All real work happens in the service.
//!
//! The same program is the installer: outside Program Files it only offers to
//! install, inside it shows the state of the service.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod client;
mod setup;
mod tray;
mod update;

use serde::Serialize;
use sift_core::protocol::{display_version, Request, Response, VERSION};
use tauri::{async_runtime::spawn_blocking, AppHandle, Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const WINDOW: &str = "main";
/// Passed by Windows at sign-in: start in the tray without a window.
pub const TRAY_ONLY: &str = "--tray";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppState {
    /// Running as the installer.
    setup: bool,
    supported: bool,
    version: &'static str,
    installed_version: Option<String>,
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    spawn_blocking(f).await.map_err(|e| e.to_string())?
}

#[tauri::command]
fn app_state() -> AppState {
    AppState {
        setup: !setup::is_installed_copy(),
        supported: setup::is_supported(),
        version: display_version(VERSION),
        installed_version: setup::installed_version(),
    }
}

#[tauri::command]
async fn request(app: AppHandle, request: Request) -> Result<Response, String> {
    let response = blocking(move || client::send(&request)).await?;
    if let Response::Status(status) = &response {
        tray::show_status(&app, Some(status));
    }
    Ok(response)
}

#[tauri::command]
async fn install() -> Result<(), String> {
    blocking(setup::request_install).await
}

/// Number of a newer release, if there is one.
#[tauri::command]
fn new_version(app: AppHandle) -> Option<String> {
    update::found(&app).map(|v| v.to_string())
}

#[tauri::command]
fn download_update(app: AppHandle) {
    update::download(&app);
}

/// Leaves the installer for the installed app.
#[tauri::command]
fn open_installed(app: AppHandle) -> Result<(), String> {
    setup::open_installed().map_err(|e| e.to_string())?;
    app.exit(0);
    Ok(())
}

pub fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
        return;
    }
    let built = WebviewWindowBuilder::new(app, WINDOW, WebviewUrl::default())
        .title("Sift")
        .inner_size(430.0, 700.0)
        .min_inner_size(380.0, 480.0)
        .maximizable(false)
        .build();
    if let Ok(window) = built {
        let _ = window.set_focus();
    }
}

fn main() {
    let context = tauri::generate_context!();
    match std::env::args().nth(1).as_deref() {
        Some(setup::INSTALL) => std::process::exit(setup::exit_code(setup::install())),
        Some(setup::REMOVE) => std::process::exit(setup::exit_code(setup::remove())),
        Some(setup::UNINSTALL) => return setup::uninstall(&context.config().identifier),
        _ => {}
    }
    let tray_only = std::env::args().any(|a| a == TRAY_ONLY);
    let installed = setup::is_installed_copy();
    let mut builder = tauri::Builder::default();
    if installed {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| show_window(app)));
    }
    builder
        .invoke_handler(tauri::generate_handler![
            app_state,
            request,
            install,
            open_installed,
            new_version,
            download_update
        ])
        .setup(move |app| {
            if installed {
                tray::create(app.handle())?;
                update::watch(app.handle());
            }
            if !(installed && tray_only) {
                show_window(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window frees the web view; the tray icon stays.
            if let WindowEvent::CloseRequested { .. } = event {
                let _ = window.destroy();
            }
        })
        .build(context)
        .expect("tauri starts")
        .run(move |_, event| match event {
            tauri::RunEvent::ExitRequested { code: None, api, .. } if installed => api.prevent_exit(),
            _ => {}
        });
}
