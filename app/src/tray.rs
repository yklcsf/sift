//! Tray icon: one click opens the window, the menu pauses and resumes.

use std::{sync::Mutex, thread, time::Duration};

use sift_core::protocol::{Request, Response, Status};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Wry,
};

use crate::{
    client, show_window,
    update::{self, Version},
};

const ID: &str = "sift";
const POLL: Duration = Duration::from_secs(10);

struct Tray {
    menu: Menu<Wry>,
    toggle: MenuItem<Wry>,
    enabled: Mutex<Option<bool>>,
}

/// `dot` marks that a newer version is out.
fn icon(on: bool, dot: bool) -> Image<'static> {
    let bytes: &[u8] =
        if on { include_bytes!("../icons/tray-on.png") } else { include_bytes!("../icons/tray-off.png") };
    let image = Image::from_bytes(bytes).expect("embedded icon is valid");
    if !dot {
        return image;
    }
    let (width, height) = (image.width(), image.height());
    let mut pixels = image.rgba().to_vec();
    for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = (i as u32 % width, i as u32 / width);
        let distance = ((width - 7).abs_diff(x).pow(2) + 6u32.abs_diff(y).pow(2)) as f32;
        if distance <= 25.0 {
            *pixel = [0xff, 0xd1, 0x4a, 0xff];
        } else if distance <= 45.0 {
            *pixel = [0x25, 0x1a, 0x3b, 0xff];
        }
    }
    Image::new_owned(pixels, width, height)
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Pencereyi aç", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "Duraklat", false, None::<&str>)?;
    let hide = MenuItem::with_id(app, "hide", "Simgeyi gizle", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &toggle, &hide])?;
    TrayIconBuilder::with_id(ID)
        .icon(icon(false, false))
        .tooltip("Sift")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "toggle" => toggle_engine(app),
            "update" => update::download(app),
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
    app.manage(Tray { menu, toggle, enabled: Mutex::new(None) });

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

pub fn show_update(app: &AppHandle, version: Version) {
    let Some(state) = app.try_state::<Tray>() else { return };
    let text = format!("Sift {version} sürümünü indir");
    match state.menu.get("update") {
        Some(item) => {
            let _ = item.as_menuitem().map(|i| i.set_text(text));
        }
        None => {
            if let Ok(item) = MenuItem::with_id(app, "update", text, true, None::<&str>) {
                let _ = state.menu.prepend(&item);
            }
        }
    }
    refresh(app);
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
    let new = update::found(app);
    let text = new.map_or(text.to_string(), |v| format!("{text}, yeni sürüm var: {v}"));
    *state.enabled.lock().unwrap() = status.map(|s| s.enabled);
    let _ = tray.set_icon(Some(icon(working, new.is_some())));
    let _ = tray.set_tooltip(Some(text));
    let _ = state.toggle.set_enabled(status.is_some());
    let _ = state.toggle.set_text(if status.is_none_or(|s| s.enabled) { "Duraklat" } else { "Devam et" });
}
