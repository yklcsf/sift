//! Installs, updates and removes the program.
//!
//! The downloaded file is the installer. It puts the app, the service and the
//! driver into Program Files, where only administrators can change them.

use std::{
    ffi::OsStr,
    fs, io,
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

use sift_core::protocol::{display_version, SERVICE, VERSION};
use windows::{
    core::{Interface, HSTRING},
    Win32::{
        System::Com::{CoCreateInstance, CoInitializeEx, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED},
        UI::Shell::{IShellLinkW, ShellLink},
    },
};
use windows_service::{
    service::{ServiceAccess, ServiceState},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
        },
        Threading::{
            GetExitCodeProcess, GetProcessId, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        },
    },
    UI::{
        Shell::{
            SHChangeNotify, ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM,
            SHCNF_FLUSH, SHCNF_IDLIST, SHCNF_PATHW, SHELLEXECUTEINFOW,
        },
        WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONERROR, MB_ICONQUESTION, MB_YESNO, SW_HIDE},
    },
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

use crate::TRAY_ONLY;

/// Needs administrator rights; started by the installer window.
pub const INSTALL: &str = "--install";
/// Started from the list of installed apps, without special rights.
pub const UNINSTALL: &str = "--uninstall";
/// Needs administrator rights; second half of `UNINSTALL`.
pub const REMOVE: &str = "--remove";

const NAME: &str = "Sift";
const APP_EXE: &str = "Sift.exe";
const SERVICE_EXE: &str = "sift-service.exe";
const PAYLOAD: [(&str, &[u8]); 5] = [
    (SERVICE_EXE, include_bytes!(concat!(env!("OUT_DIR"), "/sift-service.exe"))),
    ("WinDivert.dll", include_bytes!(concat!(env!("OUT_DIR"), "/WinDivert.dll"))),
    ("WinDivert64.sys", include_bytes!(concat!(env!("OUT_DIR"), "/WinDivert64.sys"))),
    ("WinDivert-LICENSE.txt", include_bytes!(concat!(env!("OUT_DIR"), "/WinDivert-LICENSE.txt"))),
    ("THIRD-PARTY-NOTICES.md", include_bytes!(concat!(env!("OUT_DIR"), "/THIRD-PARTY-NOTICES.md"))),
];

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Sift";
const WINDOWS_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const WINDOWS_11: u32 = 22000;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PATIENCE: Duration = Duration::from_secs(45);
const EXIT_FAILED: i32 = 1;

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn from_environment(variable: &str, fallback: &str) -> PathBuf {
    std::env::var_os(variable).map_or_else(|| PathBuf::from(fallback), PathBuf::from)
}

fn directory() -> PathBuf {
    from_environment("ProgramFiles", r"C:\Program Files").join(NAME)
}

fn installed_exe() -> PathBuf {
    directory().join(APP_EXE)
}

fn shortcut() -> PathBuf {
    from_environment("ProgramData", r"C:\ProgramData")
        .join(r"Microsoft\Windows\Start Menu\Programs")
        .join(NAME)
        .with_extension("lnk")
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

/// False for the downloaded installer, true for the copy in Program Files.
pub fn is_installed_copy() -> bool {
    std::env::current_exe().is_ok_and(|exe| same_path(&exe, &installed_exe()))
}

pub fn installed_version() -> Option<String> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(UNINSTALL_KEY).ok()?;
    key.get_value("DisplayVersion").ok()
}

pub fn is_supported() -> bool {
    let build = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(WINDOWS_KEY)
        .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber"));
    build.is_ok_and(|b| b.parse::<u32>().is_ok_and(|b| b >= WINDOWS_11))
}

/// Starts the installed app with normal rights.
pub fn open_installed() -> io::Result<()> {
    Command::new(installed_exe()).spawn().map(drop)
}

/// Runs this program again with administrator rights and returns its process id.
fn run_elevated(action: &str, wait: bool) -> Result<u32, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (verb, file, arguments) = (wide("runas"), wide(exe), wide(action));
    // SAFETY: the struct is plain data; every pointer outlives the call.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = arguments.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(if GetLastError() == ERROR_CANCELLED {
                "Yönetici izni verilmedi.".into()
            } else {
                "Yönetici izni istenemedi.".into()
            });
        }
        let id = GetProcessId(info.hProcess);
        let mut code = 0;
        if wait {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut code);
        }
        CloseHandle(info.hProcess);
        if code == 0 {
            Ok(id)
        } else {
            Err("Kurulum tamamlanamadı. Antivirüs dosyaları engellemiş olabilir.".into())
        }
    }
}

pub fn request_install() -> Result<(), String> {
    if !is_supported() {
        return Err("Sift için Windows 11 gerekir.".into());
    }
    run_elevated(INSTALL, true).map(drop)
}

pub fn exit_code(result: io::Result<()>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(_) => EXIT_FAILED,
    }
}

fn message(text: &str, style: u32) -> i32 {
    // SAFETY: both strings are NUL-terminated and outlive the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide(NAME).as_ptr(), style) }
}

fn service_command(action: &str) -> io::Result<()> {
    let status = Command::new(directory().join(SERVICE_EXE)).arg(action).creation_flags(CREATE_NO_WINDOW).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{action}: {status}")))
    }
}

fn stop_service() {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP;
    let Ok(service) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE, access))
    else {
        return;
    };
    let _ = service.stop();
    let start = Instant::now();
    while start.elapsed() < PATIENCE && !service.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped)
    {
        thread::sleep(Duration::from_millis(200));
    }
}

/// Ends other running copies of the installed app, which lock its file.
/// `keep` is the elevated helper, which runs from the same file.
fn end_running_app(keep: Option<u32>) {
    let target = installed_exe();
    // SAFETY: every handle is checked before use and closed exactly once.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            if entry.th32ProcessID != std::process::id() && Some(entry.th32ProcessID) != keep {
                end_process(entry.th32ProcessID, &target);
            }
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
}

unsafe fn end_process(id: u32, target: &Path) {
    let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, id);
    if process.is_null() {
        return;
    }
    let mut path = [0u16; 1024];
    let mut length = path.len() as u32;
    if QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut length) != 0
        && same_path(Path::new(&String::from_utf16_lossy(&path[..length as usize])), target)
    {
        TerminateProcess(process, 0);
        WaitForSingleObject(process, 5000);
    }
    CloseHandle(process);
}

/// Retries for a while: files stay locked for a moment after a program ends.
fn patiently(mut action: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    let start = Instant::now();
    loop {
        match action() {
            Err(_) if start.elapsed() < Duration::from_secs(8) => thread::sleep(Duration::from_millis(250)),
            result => return result,
        }
    }
}

fn create_shortcut() -> windows::core::Result<()> {
    // SAFETY: plain COM calls on this thread, which stays initialized.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(installed_exe().as_path()))?;
        link.SetWorkingDirectory(&HSTRING::from(directory().as_path()))?;
        link.cast::<IPersistFile>()?.Save(&HSTRING::from(shortcut().as_path()), true)
    }
}

/// Adds the app to the list of installed apps and to sign-in.
fn register() -> io::Result<()> {
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    let exe = installed_exe().display().to_string();
    let (key, _) = machine.create_subkey(UNINSTALL_KEY)?;
    let size: u64 = fs::read_dir(directory())?.flatten().filter_map(|f| f.metadata().ok()).map(|m| m.len()).sum();
    key.set_value("DisplayName", &NAME)?;
    key.set_value("DisplayVersion", &display_version(VERSION))?;
    key.set_value("DisplayIcon", &exe)?;
    key.set_value("InstallLocation", &directory().display().to_string())?;
    key.set_value("UninstallString", &format!("\"{exe}\" {UNINSTALL}"))?;
    key.set_value("EstimatedSize", &((size / 1024) as u32))?;
    key.set_value("NoModify", &1u32)?;
    key.set_value("NoRepair", &1u32)?;
    let (run, _) = machine.create_subkey(RUN_KEY)?;
    run.set_value(NAME, &format!("\"{exe}\" {TRAY_ONLY}"))
}

pub fn install() -> io::Result<()> {
    if PAYLOAD.iter().any(|(_, bytes)| bytes.is_empty()) {
        return Err(io::Error::other("built without payload"));
    }
    let directory = directory();
    fs::create_dir_all(&directory)?;
    stop_service();
    end_running_app(None);
    for (name, bytes) in PAYLOAD {
        let path = directory.join(name);
        // A loaded driver cannot be overwritten, and need not be if unchanged.
        if fs::read(&path).is_ok_and(|old| old == bytes) {
            continue;
        }
        patiently(|| fs::write(&path, bytes))?;
    }
    let this = std::env::current_exe()?;
    patiently(|| fs::copy(&this, installed_exe()).map(drop))?;
    service_command("install")?;
    create_shortcut().map_err(io::Error::other)?;
    register()?;
    refresh_icons();
    Ok(())
}

/// Windows remembers icons by path and would keep showing an older one.
fn refresh_icons() {
    // SAFETY: the paths are NUL-terminated and outlive the calls.
    unsafe {
        for path in [installed_exe(), shortcut()] {
            SHChangeNotify(SHCNE_UPDATEITEM as i32, SHCNF_PATHW, wide(path).as_ptr().cast(), std::ptr::null());
        }
        SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST | SHCNF_FLUSH, std::ptr::null(), std::ptr::null());
    }
}

/// Asks the user, then hands over to an elevated copy.
pub fn uninstall(user_data: &str) {
    let question = "Sift kaldırılsın mı?\n\nEklediğiniz siteler ve ayarlar silinir. DNS ayarınız eski hâline döner.";
    if message(question, MB_YESNO | MB_ICONQUESTION) != IDYES {
        return;
    }
    match run_elevated(REMOVE, false) {
        Ok(helper) => end_running_app(Some(helper)),
        Err(e) => {
            message(&e, MB_ICONERROR);
            return;
        }
    }
    let data = from_environment("LOCALAPPDATA", "").join(user_data);
    if data.is_absolute() {
        let _ = patiently(|| fs::remove_dir_all(&data));
    }
}

pub fn remove() -> io::Result<()> {
    let result = remove_everything();
    if result.is_err() {
        message("Sift tam olarak kaldırılamadı. Bilgisayarı yeniden başlatıp tekrar deneyin.", MB_ICONERROR);
    }
    result
}

fn remove_everything() -> io::Result<()> {
    let ignore_missing = |result: io::Result<()>| match result {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    if directory().join(SERVICE_EXE).exists() {
        service_command("uninstall")?;
    }
    end_running_app(None);
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    ignore_missing(machine.create_subkey(RUN_KEY)?.0.delete_value(NAME))?;
    ignore_missing(fs::remove_file(shortcut()))?;
    move_own_file_away()?;
    patiently(|| ignore_missing(fs::remove_dir_all(directory())))?;
    ignore_missing(machine.delete_subkey_all(UNINSTALL_KEY))
}

/// A running program cannot delete its file, but it can move it. Windows
/// deletes it at the next restart.
fn move_own_file_away() -> io::Result<()> {
    if !is_installed_copy() {
        return Ok(());
    }
    let name = format!("{NAME}-{}.tmp", std::process::id());
    let away = from_environment("SystemRoot", r"C:\Windows").join("Temp").join(name);
    fs::rename(installed_exe(), &away)?;
    // SAFETY: NUL-terminated path; no target means delete.
    unsafe { MoveFileExW(wide(&away).as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    Ok(())
}
