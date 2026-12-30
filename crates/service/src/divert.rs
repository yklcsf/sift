//! Thin wrapper over WinDivert.dll, loaded from the program's own directory.

use std::{ffi::CString, io, os::windows::ffi::OsStrExt, path::Path, sync::OnceLock};

use windows_sys::Win32::{
    Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE},
    System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH},
};

pub const FLAG_SNIFF: u64 = 0x1;
pub const FLAG_RECV_ONLY: u64 = 0x4;
const LAYER_NETWORK: i32 = 0;
const SHUTDOWN_RECV: u32 = 1;
const BATCH: usize = 64;
const BUFFER: usize = 256 * 1024;

const OUTBOUND: u32 = 1 << 17;
const CHECKSUMS: u32 = 1 << 21 | 1 << 22;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    timestamp: i64,
    bits: u32,
    reserved: u32,
    data: [u64; 8],
}

impl Address {
    pub fn is_outbound(&self) -> bool {
        self.bits & OUTBOUND != 0
    }
    /// Declares the IP and TCP checksums final.
    pub fn mark_checksums(&mut self) {
        self.bits |= CHECKSUMS;
    }
}

type Open = unsafe extern "C" fn(*const u8, i32, i16, u64) -> HANDLE;
type RecvEx =
    unsafe extern "C" fn(HANDLE, *mut u8, u32, *mut u32, u64, *mut Address, *mut u32, *mut core::ffi::c_void) -> i32;
type SendEx =
    unsafe extern "C" fn(HANDLE, *const u8, u32, *mut u32, u64, *const Address, u32, *mut core::ffi::c_void) -> i32;
type Shutdown = unsafe extern "C" fn(HANDLE, u32) -> i32;
type Close = unsafe extern "C" fn(HANDLE) -> i32;

struct Api {
    open: Open,
    recv: RecvEx,
    send: SendEx,
    shutdown: Shutdown,
    close: Close,
}

static API: OnceLock<Api> = OnceLock::new();

pub fn load(dir: &Path) -> io::Result<()> {
    if API.get().is_some() {
        return Ok(());
    }
    let path: Vec<u16> = dir.join("WinDivert.dll").as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `path` is NUL-terminated; the signatures match windivert.h 2.2.
    let api = unsafe {
        let module = LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        macro_rules! symbol {
            ($name:literal, $kind:ty) => {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $kind>(
                    GetProcAddress(module, $name.as_ptr()).ok_or_else(io::Error::last_os_error)?,
                )
            };
        }
        Api {
            open: symbol!(b"WinDivertOpen\0", Open),
            recv: symbol!(b"WinDivertRecvEx\0", RecvEx),
            send: symbol!(b"WinDivertSendEx\0", SendEx),
            shutdown: symbol!(b"WinDivertShutdown\0", Shutdown),
            close: symbol!(b"WinDivertClose\0", Close),
        }
    };
    let _ = API.set(api);
    Ok(())
}

pub struct Divert(HANDLE);

// SAFETY: WinDivert handles may be used from several threads at once.
unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}

pub struct Batch {
    bytes: Vec<u8>,
    len: usize,
    addresses: Vec<Address>,
    count: usize,
}

impl Batch {
    pub fn new() -> Batch {
        // SAFETY: Address is plain old data, all-zero is valid.
        let empty: Address = unsafe { std::mem::zeroed() };
        Batch { bytes: vec![0; BUFFER], len: 0, addresses: vec![empty; BATCH], count: 0 }
    }

    /// Visits every packet with its address.
    pub fn each(&mut self, mut f: impl FnMut(&mut [u8], &mut Address)) {
        let mut rest = &mut self.bytes[..self.len];
        for address in &mut self.addresses[..self.count] {
            let Some(n) = sift_core::packet::ip_len(rest) else { return };
            let (packet, tail) = rest.split_at_mut(n);
            f(packet, address);
            rest = tail;
        }
    }
}

impl Divert {
    pub fn open(filter: &str, priority: i16, flags: u64) -> io::Result<Divert> {
        let api = API.get().ok_or_else(|| io::Error::other("WinDivert not loaded"))?;
        let filter = CString::new(filter)?;
        // SAFETY: valid NUL-terminated filter string.
        let handle = unsafe { (api.open)(filter.as_ptr().cast(), LAYER_NETWORK, priority, flags) };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            // SAFETY: trivially safe.
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        Ok(Divert(handle))
    }

    /// Blocks for the next packets. `false` once the handle is shut down.
    pub fn recv(&self, batch: &mut Batch) -> bool {
        let api = API.get().expect("handle exists");
        let (mut got, mut address_bytes) = (0u32, (BATCH * size_of::<Address>()) as u32);
        // SAFETY: both buffers are as large as declared.
        let ok = unsafe {
            (api.recv)(
                self.0,
                batch.bytes.as_mut_ptr(),
                batch.bytes.len() as u32,
                &mut got,
                0,
                batch.addresses.as_mut_ptr(),
                &mut address_bytes,
                std::ptr::null_mut(),
            )
        };
        batch.len = if ok != 0 { got as usize } else { 0 };
        batch.count = if ok != 0 { address_bytes as usize / size_of::<Address>() } else { 0 };
        ok != 0
    }

    fn send_raw(&self, bytes: &[u8], addresses: &[Address]) -> bool {
        let api = API.get().expect("handle exists");
        // SAFETY: lengths describe the slices.
        unsafe {
            (api.send)(
                self.0,
                bytes.as_ptr(),
                bytes.len() as u32,
                std::ptr::null_mut(),
                0,
                addresses.as_ptr(),
                size_of_val(addresses) as u32,
                std::ptr::null_mut(),
            ) != 0
        }
    }

    pub fn send_batch(&self, batch: &Batch) -> bool {
        self.send_raw(&batch.bytes[..batch.len], &batch.addresses[..batch.count])
    }

    pub fn send(&self, packet: &[u8], address: &Address) -> bool {
        self.send_raw(packet, std::slice::from_ref(address))
    }

    /// Stops capturing. `recv` still returns what is queued, then `false`.
    pub fn shutdown(&self) {
        // SAFETY: the handle is open until drop.
        unsafe { (API.get().expect("handle exists").shutdown)(self.0, SHUTDOWN_RECV) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        // SAFETY: closed exactly once.
        unsafe { (API.get().expect("handle exists").close)(self.0) };
    }
}

/// Explains why WinDivert would not start, for the tray window.
pub fn explain(e: &io::Error) -> String {
    let text = match e.raw_os_error() {
        Some(2 | 126) => "Sürücü dosyaları bulunamadı. Antivirüs silmiş olabilir; Sift'i yeniden kurun.",
        Some(5) => "Sürücüyü başlatmak için yönetici yetkisi gerekiyor.",
        Some(577) => "Windows sürücünün imzasını kabul etmedi.",
        Some(654) => "Başka bir programın eski WinDivert sürücüsü çalışıyor. Bilgisayarı yeniden başlatın.",
        Some(1275) => "Güvenlik yazılımı sürücüyü engelledi.",
        Some(1753) => "Windows'un Temel Filtreleme Altyapısı hizmeti kapalı.",
        _ => return format!("Sürücü başlatılamadı ({e})."),
    };
    text.to_string()
}
