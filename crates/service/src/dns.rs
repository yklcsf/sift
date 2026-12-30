//! Encrypted DNS through Windows' own DNS over HTTPS.
//!
//! Servers that offer encryption are kept and only switched to it. Others,
//! such as the router's, are replaced by Cloudflare while Sift is installed.
//! Windows does the encryption, so lookups work even if this service stops.

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    process::Command,
    sync::Mutex,
};

use sift_core::{config::PreviousDns, protocol::Dns};
use windows_sys::Win32::{
    NetworkManagement::{
        IpHelper::{
            GetAdaptersAddresses, GetIfEntry2, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST,
            GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

use crate::{
    probe::{self, Via},
    shared::Shared,
};

struct Provider {
    name: &'static str,
    endpoint: &'static str,
    /// Windows ships with the entries of this provider.
    built_in: bool,
}

const ADGUARD: Provider =
    Provider { name: "AdGuard", endpoint: "https://dns.adguard-dns.com/dns-query", built_in: false };
const ADGUARD_FAMILY: Provider =
    Provider { name: "AdGuard", endpoint: "https://family.adguard-dns.com/dns-query", built_in: false };
const CLOUDFLARE: Provider =
    Provider { name: "Cloudflare", endpoint: "https://cloudflare-dns.com/dns-query", built_in: true };
const GOOGLE: Provider = Provider { name: "Google", endpoint: "https://dns.google/dns-query", built_in: true };
const QUAD9: Provider = Provider { name: "Quad9", endpoint: "https://dns.quad9.net/dns-query", built_in: true };

const KNOWN: &[(&str, &Provider)] = &[
    ("94.140.14.14", &ADGUARD),
    ("94.140.15.15", &ADGUARD),
    ("2a10:50c0::ad1:ff", &ADGUARD),
    ("2a10:50c0::ad2:ff", &ADGUARD),
    ("94.140.14.15", &ADGUARD_FAMILY),
    ("94.140.15.16", &ADGUARD_FAMILY),
    ("1.1.1.1", &CLOUDFLARE),
    ("1.0.0.1", &CLOUDFLARE),
    ("2606:4700:4700::1111", &CLOUDFLARE),
    ("2606:4700:4700::1001", &CLOUDFLARE),
    ("8.8.8.8", &GOOGLE),
    ("8.8.4.4", &GOOGLE),
    ("2001:4860:4860::8888", &GOOGLE),
    ("2001:4860:4860::8844", &GOOGLE),
    ("9.9.9.9", &QUAD9),
    ("149.112.112.112", &QUAD9),
    ("2620:fe::fe", &QUAD9),
    ("2620:fe::9", &QUAD9),
];

const REPLACEMENT_V4: [&str; 2] = ["1.1.1.1", "1.0.0.1"];
const REPLACEMENT_V6: [&str; 2] = ["2606:4700:4700::1111", "2606:4700:4700::1001"];
const REPLACEMENT_HOST: &str = "cloudflare-dns.com";
const REPLACEMENT_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
const TCPIP6: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";

/// Only one change to the DNS settings at a time.
static CHANGING: Mutex<()> = Mutex::new(());

fn known(server: &str) -> Option<&'static Provider> {
    KNOWN.iter().find(|(ip, _)| *ip == server).map(|(_, provider)| *provider)
}

struct Adapter {
    /// `{GUID}`, stable across restarts.
    id: String,
    index_v4: u32,
    index_v6: u32,
    /// A real network card with a connection, not a VPN or virtual switch.
    main: bool,
    servers: Vec<IpAddr>,
}

fn adapters() -> Vec<Adapter> {
    let mut size = 32 * 1024u32;
    let mut buffer: Vec<u64> = Vec::new();
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    for _ in 0..3 {
        buffer.resize(size as usize / 8 + 1, 0);
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `buffer` holds at least `size` aligned bytes.
        if unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, std::ptr::null(), first, &mut size) } == 0 {
            // SAFETY: on success the list and everything it points to is inside `buffer`.
            return unsafe { collect(first) };
        }
    }
    Vec::new()
}

unsafe fn collect(mut next: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut found = Vec::new();
    while let Some(a) = next.as_ref() {
        next = a.Next;
        let mut servers = Vec::new();
        let mut server = a.FirstDnsServerAddress;
        while let Some(s) = server.as_ref() {
            server = s.Next;
            let Some(raw) = s.Address.lpSockaddr.as_ref() else { continue };
            let ip: IpAddr = match raw.sa_family {
                AF_INET => {
                    let v4 = &*s.Address.lpSockaddr.cast::<SOCKADDR_IN>();
                    v4.sin_addr.S_un.S_addr.to_ne_bytes().into()
                }
                AF_INET6 => {
                    let v6 = &*s.Address.lpSockaddr.cast::<SOCKADDR_IN6>();
                    v6.sin6_addr.u.Byte.into()
                }
                _ => continue,
            };
            if !is_placeholder(ip) {
                servers.push(ip);
            }
        }
        let connected = a.OperStatus == IfOperStatusUp && !a.FirstGatewayAddress.is_null();
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = a.Luid;
        // The first flag is HardwareInterface.
        let hardware = GetIfEntry2(&mut row) == 0 && row.InterfaceAndOperStatusFlags._bitfield & 1 == 1;
        found.push(Adapter {
            id: std::ffi::CStr::from_ptr(a.AdapterName.cast()).to_string_lossy().into_owned(),
            index_v4: a.Anonymous1.Anonymous.IfIndex,
            index_v6: a.Ipv6IfIndex,
            main: connected && hardware,
            servers,
        });
    }
    found
}

/// Windows lists fec0:: servers when none are configured; nobody answers there.
fn is_placeholder(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0)
}

fn run(program: &str, arguments: &[&str]) -> bool {
    let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    Command::new(root.join("System32").join(program)).args(arguments).output().is_ok_and(|o| o.status.success())
}

fn encrypt(server: &str) -> bool {
    let Some(provider) = known(server) else { return false };
    let (server, endpoint) = (format!("server={server}"), format!("dohtemplate={}", provider.endpoint));
    // Falling back to plain DNS beats having no internet at all.
    let rest = [&server, &endpoint, "autoupgrade=yes", "udpfallback=yes"];
    let with = |verb| run("netsh.exe", &[&["dnsclient", verb, "encryption"], &rest[..]].concat());
    with("add") || with("set")
}

fn stop_encrypting(server: &str) {
    let argument = format!("server={server}");
    match known(server) {
        Some(provider) if provider.built_in => {
            let endpoint = format!("dohtemplate={}", provider.endpoint);
            let rest = [&argument, &endpoint, "autoupgrade=no", "udpfallback=no"];
            run("netsh.exe", &[&["dnsclient", "set", "encryption"], &rest[..]].concat());
        }
        _ => {
            run("netsh.exe", &["dnsclient", "delete", "encryption", &argument]);
        }
    }
}

/// Manually set servers of an adapter, comma separated.
fn manual_servers(parameters: &str, id: &str) -> String {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"{parameters}\Interfaces\{id}"))
        .and_then(|k| k.get_value::<String, _>("NameServer"))
        .unwrap_or_default()
        .replace(' ', ",")
}

/// An empty list means automatic.
fn set_servers(family: &str, index: u32, servers: &[&str]) {
    let name = format!("name={index}");
    let set = |rest: &[&str]| run("netsh.exe", &[&["interface", family], rest].concat());
    let Some((first, others)) = servers.split_first() else {
        set(&["set", "dnsservers", &name, "source=dhcp"]);
        return;
    };
    set(&["set", "dnsservers", &name, "source=static", &format!("address={first}"), "validate=no"]);
    for (i, server) in others.iter().enumerate() {
        let (address, position) = (format!("address={server}"), format!("index={}", i + 2));
        set(&["add", "dnsservers", &name, &address, &position, "validate=no"]);
    }
}

/// Company networks need their own DNS servers to find internal names.
fn is_managed() -> bool {
    let domain = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(TCPIP).and_then(|k| k.get_value::<String, _>("Domain"));
    domain.is_ok_and(|d| !d.is_empty())
}

fn replacement_answers(shared: &Shared) -> bool {
    let address = (REPLACEMENT_ADDRESS, 443).into();
    probe::handshake_at(address, REPLACEMENT_HOST, Via::Direct(&shared.own_ports, None)).is_ok()
}

fn replace(shared: &Shared, adapter: &Adapter) {
    let has_v6 = adapter.servers.iter().any(IpAddr::is_ipv6);
    let previous =
        PreviousDns { v4: manual_servers(TCPIP, &adapter.id), v6: has_v6.then(|| manual_servers(TCPIP6, &adapter.id)) };
    // Saved first, so that a crash never loses the way back.
    shared.update(|c| {
        c.replaced_dns.entry(adapter.id.clone()).or_insert(previous);
    });
    set_servers("ipv4", adapter.index_v4, &REPLACEMENT_V4);
    if has_v6 {
        set_servers("ipv6", adapter.index_v6, &REPLACEMENT_V6);
    }
    shared.log("dns servers replaced");
}

/// Puts back what was there, unless somebody has changed it since.
fn put_back(adapter: &Adapter, previous: &PreviousDns) {
    let list = |text: &str| text.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>();
    let restore = |family, parameters, index, ours: [&str; 2], before: &str| {
        if list(&manual_servers(parameters, &adapter.id)) == ours {
            let before = list(before);
            set_servers(family, index, &before.iter().map(String::as_str).collect::<Vec<_>>());
        }
    };
    restore("ipv4", TCPIP, adapter.index_v4, REPLACEMENT_V4, &previous.v4);
    if let Some(v6) = &previous.v6 {
        restore("ipv6", TCPIP6, adapter.index_v6, REPLACEMENT_V6, v6);
    }
}

fn put_all_back(shared: &Shared) {
    let replaced = shared.config().replaced_dns;
    if replaced.is_empty() {
        return;
    }
    for adapter in adapters() {
        if let Some(previous) = replaced.get(&adapter.id) {
            put_back(&adapter, previous);
        }
    }
    shared.update(|c| c.replaced_dns.clear());
    shared.log("dns servers restored");
}

/// Brings Windows in line with the setting.
pub fn sync(shared: &Shared) {
    if !shared.config().encrypt_dns {
        return restore_all(shared);
    }
    let _guard = CHANGING.lock().unwrap();
    let main: Vec<Adapter> = adapters().into_iter().filter(|a| a.main && !a.servers.is_empty()).collect();
    if main.is_empty() {
        return;
    }
    let foreign = |a: &&Adapter| a.servers.iter().any(|s| known(&s.to_string()).is_none());
    let changed = main.iter().any(|a| foreign(&a)) || !shared.config().replaced_dns.is_empty();
    if changed && !is_managed() {
        if replacement_answers(shared) {
            main.iter().filter(foreign).for_each(|a| replace(shared, a));
        } else {
            shared.log("replacement dns not reachable");
            put_all_back(shared);
        }
    }

    let config = shared.config();
    let mut servers: BTreeSet<String> =
        adapters().iter().filter(|a| a.main).flat_map(|a| &a.servers).map(IpAddr::to_string).collect();
    if !config.replaced_dns.is_empty() {
        servers.extend(REPLACEMENT_V4.iter().chain(&REPLACEMENT_V6).map(|s| s.to_string()));
    }
    let done: Vec<String> =
        servers.into_iter().filter(|s| !config.encrypted_dns.contains(s)).filter(|s| encrypt(s)).collect();
    if !done.is_empty() {
        shared.log(&format!("dns encryption on for {} server(s)", done.len()));
        shared.update(|c| c.encrypted_dns.extend(done));
        run("ipconfig.exe", &["/flushdns"]);
    }
}

pub fn restore_all(shared: &Shared) {
    let _guard = CHANGING.lock().unwrap();
    put_all_back(shared);
    let servers = shared.config().encrypted_dns;
    if !servers.is_empty() {
        servers.iter().for_each(|s| stop_encrypting(s));
        shared.update(|c| c.encrypted_dns.clear());
    }
}

pub fn status(shared: &Shared) -> Dns {
    let config = shared.config();
    let servers: Vec<String> =
        adapters().iter().filter(|a| a.main).flat_map(|a| &a.servers).map(IpAddr::to_string).collect();
    Dns {
        wanted: config.encrypt_dns,
        encrypted: !servers.is_empty() && servers.iter().all(|s| config.encrypted_dns.contains(s)),
        provider: servers.first().and_then(|s| known(s)).map(|p| p.name.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_servers_are_canonical_addresses() {
        for (ip, provider) in KNOWN {
            assert_eq!(ip.parse::<IpAddr>().unwrap().to_string(), *ip);
            assert!(provider.endpoint.starts_with("https://"));
        }
    }

    #[test]
    fn replacement_servers_are_known() {
        assert!(REPLACEMENT_V4.iter().chain(&REPLACEMENT_V6).all(|s| known(s).is_some()));
    }

    #[test]
    fn placeholder_servers_are_ignored() {
        assert!(is_placeholder("fec0:0:0:ffff::1".parse().unwrap()));
        assert!(!is_placeholder("2606:4700:4700::1111".parse().unwrap()));
        assert!(!is_placeholder("192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn finds_the_adapters_of_this_computer() {
        for adapter in adapters() {
            assert!(adapter.id.starts_with('{'), "{}", adapter.id);
        }
    }
}
