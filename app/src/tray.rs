//! Tray icon: one click opens the window, the menu pauses and resumes.

use std::{sync::Mutex, thread, time::Duration};

use sift_core::protocol::{Request, Response, Status};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Wry,
};

use crate::{client, show_window};

const ID: &str = "sift";
const POLL: Duration = Duration::from_secs(10);

struct Tray {
    toggle: MenuItem<Wry>,
    enabled: Mutex<Option<bool>>,
}

fn icon(on: bool) -> Image<'static> {
    let bytes: &[u8] =
        if on { include_bytes!("../icons/tray-on.png") } else { include_bytes!("../icons/tray-off.png") };
    Image::from_bytes(bytes).expect("embedded icon is valid")
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Pencereyi aç", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Duraklat", false, None::<&str>)?;
    let hide = MenuItem::with_id(app, "hide", "Simgeyi gizle", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &toggle, &hide])?;
    TrayIconBuilder::with_id(ID)
        .icon(icon(false))
        .tooltip("Sift")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "toggle" => toggle_engine(app),
            // The service keeps working. The icon returns at the next sign-in
            // or when the app is opened.
            "hide" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_window(tray.app_handle());
            }
        })
        .build(app)?;
    app.manage(Tray { toggle, enabled: Mutex::new(None) });

    let app = app.clone();
    thread::spawn(move || loop {
        refresh(&app);
        thread::sleep(POLL);
    });
    Ok(())
}

fn refresh(app: &AppHandle) {
    match client::send(&Request::Status) {
        Ok(Response::Status(status)) => show_status(app, Some(&status)),
        _ => show_status(app, None),
    }
}

fn toggle_engine(app: &AppHandle) {
    let app = app.clone();
    thread::spawn(move || {
        let on = *app.state::<Tray>().enabled.lock().unwrap();
        if let Some(on) = on {
            let _ = client::send(&Request::SetEnabled { on: !on });
        }
        refresh(&app);
    });
}

pub fn show_status(app: &AppHandle, status: Option<&Status>) {
    let (Some(tray), Some(state)) = (app.tray_by_id(ID), app.try_state::<Tray>()) else { return };
    let working = status.is_some_and(|s| s.enabled && s.problem.is_none());
    let text = match status {
        None => "Sift: hizmet çalışmıyor",
        Some(s) if !s.enabled => "Sift: duraklatıldı",
        Some(s) if s.problem.is_some() => "Sift: sorun var",
        Some(_) => "Sift: açık",
    };
    *state.enabled.lock().unwrap() = status.map(|s| s.enabled);
    let _ = tray.set_icon(Some(icon(working)));
    let _ = tray.set_tooltip(Some(text));
    let _ = state.toggle.set_enabled(status.is_some());
    let _ = state.toggle.set_text(if status.is_none_or(|s| s.enabled) { "Duraklat" } else { "Devam et" });
}
