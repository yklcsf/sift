//! Embeds the service and the driver so that the app ships as a single file.

use std::{env, fs, path::Path};

const PAYLOAD: [&str; 5] =
    ["sift-service.exe", "WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt", "THIRD-PARTY-NOTICES.md"];

fn main() {
    let source = Path::new("../dist/payload");
    let target = env::var("OUT_DIR").expect("set by cargo");
    let release = env::var("PROFILE").is_ok_and(|p| p == "release");
    for name in PAYLOAD {
        let from = source.join(name);
        println!("cargo:rerun-if-changed={}", from.display());
        let bytes = match fs::read(&from) {
            Ok(b) => b,
            // Lets `cargo check` and debug builds work without the payload.
            Err(_) if !release => Vec::new(),
            Err(e) => panic!("{}: {e}. Use build.ps1 for release builds.", from.display()),
        };
        fs::write(Path::new(&target).join(name), bytes).expect("OUT_DIR is writable");
    }
    tauri_build::build();
}
