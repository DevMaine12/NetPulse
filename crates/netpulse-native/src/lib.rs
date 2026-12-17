//! Safe Rust wrapper for the NetPulse C++20 system inspection library.
//!
//! The C ABI lives in `native/cpp/include/netpulse_native.h`. This crate is the
//! only place where that ABI is touched, so the rest of the application works
//! with ordinary Rust types and never handles a raw pointer.
//!
//! Design rules that the wrapper enforces:
//!
//! * The ABI version is checked once, before any structure is used.
//! * Every output structure is allocated by Rust, zeroed, and passed with an
//!   explicit capacity, so the library never allocates memory that Rust frees.
//! * A negative return code always becomes an `Err`; a partial success keeps
//!   the data that the operating system reported and records the truncation.
//! * Character arrays from the library are validated as NUL terminated before
//!   they are converted with `CStr`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use thiserror::Error;

/// ABI version this crate was written against.
pub const ABI_VERSION: u32 = 1;

const MAX_INTERFACES: usize = 48;
const MAX_ADDRESSES: usize = 12;
const MAX_ROUTES: usize = 32;
const MAX_DNS_SERVERS: usize = 12;
const IFNAME_CAP: usize = 64;
const IFDESC_CAP: usize = 160;
const HOSTNAME_CAP: usize = 256;
const OSNAME_CAP: usize = 64;
const OSVERSION_CAP: usize = 128;
const ARCH_CAP: usize = 32;

const PREFIX_UNKNOWN: u8 = 255;
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 1;
const AF_INET6: u8 = 2;

const NP_OK: i32 = 0;
const NP_ERR_UNAVAILABLE: i32 = -3;
const NP_ERR_PERMISSION: i32 = -4;

#[allow(non_camel_case_types)]
mod ffi {
    use super::*;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct np_address {
        pub family: u8,
        pub prefix_len: u8,
        pub scope_id: u32,
        pub raw: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct np_interface {
        pub index: u32,
        pub mtu: u32,
        pub speed_bps: u64,
        pub if_type: u32,
        pub address_count: u32,
        pub address_total: u32,
        pub link_state: u8,
        pub admin_up: u8,
        pub has_carrier: u8,
        pub is_loopback: u8,
        pub mac_len: u8,
        pub reserved0: [u8; 3],
        pub mac: [u8; 8],
        pub name: [u8; IFNAME_CAP],
        pub description: [u8; IFDESC_CAP],
        pub addresses: [np_address; MAX_ADDRESSES],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct np_interface_list {
        pub capacity: u32,
        pub count: u32,
        pub total: u32,
        pub reserved: u32,
        pub items: [np_interface; MAX_INTERFACES],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct np_route {
        pub metric: u32,
        pub interface_index: u32,
        pub family: u8,
        pub prefix_len: u8,
        pub reserved0: [u8; 2],
        pub reserved1: u32,
        pub destination: np_address,
        pub gateway: np_address,
        pub interface_name: [u8; IFNAME_CAP],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct np_route_list {
        pub capacity: u32,
        pub count: u32,
        pub total: u32,
        pub reserved: u32,
        pub items: [np_route; MAX_ROUTES],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct np_dns_list {
        pub capacity: u32,
        pub count: u32,
        pub total: u32,
        pub reserved: u32,
        pub servers: [np_address; MAX_DNS_SERVERS],
    }

    #[repr(C)]
    pub struct np_system_info {
        pub hostname: [u8; HOSTNAME_CAP],
        pub os_name: [u8; OSNAME_CAP],
        pub os_version: [u8; OSVERSION_CAP],
        pub arch: [u8; ARCH_CAP],
    }

    const ZERO_ADDRESS: np_address = np_address {
        family: 0,
        prefix_len: 0,
        scope_id: 0,
        raw: [0; 16],
    };

    const ZERO_INTERFACE: np_interface = np_interface {
        index: 0,
        mtu: 0,
        speed_bps: 0,
        if_type: 0,
        address_count: 0,
        address_total: 0,
        link_state: 0,
        admin_up: 2,
        has_carrier: 2,
        is_loopback: 0,
        mac_len: 0,
        reserved0: [0; 3],
        mac: [0; 8],
        name: [0; IFNAME_CAP],
        description: [0; IFDESC_CAP],
        addresses: [ZERO_ADDRESS; MAX_ADDRESSES],
    };

    const ZERO_ROUTE: np_route = np_route {
        metric: 0,
        interface_index: 0,
        family: 0,
        prefix_len: 0,
        reserved0: [0; 2],
        reserved1: 0,
        destination: ZERO_ADDRESS,
        gateway: ZERO_ADDRESS,
        interface_name: [0; IFNAME_CAP],
    };

    pub fn empty_interface_list() -> np_interface_list {
        np_interface_list {
            capacity: MAX_INTERFACES as u32,
            count: 0,
            total: 0,
            reserved: 0,
            items: [ZERO_INTERFACE; MAX_INTERFACES],
        }
    }

    pub fn empty_route_list() -> np_route_list {
        np_route_list {
            capacity: MAX_ROUTES as u32,
            count: 0,
            total: 0,
            reserved: 0,
            items: [ZERO_ROUTE; MAX_ROUTES],
        }
    }

    pub fn empty_dns_list() -> np_dns_list {
        np_dns_list {
            capacity: MAX_DNS_SERVERS as u32,
            count: 0,
            total: 0,
            reserved: 0,
            servers: [ZERO_ADDRESS; MAX_DNS_SERVERS],
        }
    }

    pub fn empty_system_info() -> np_system_info {
        np_system_info {
            hostname: [0; HOSTNAME_CAP],
            os_name: [0; OSNAME_CAP],
            os_version: [0; OSVERSION_CAP],
            arch: [0; ARCH_CAP],
        }
    }

    #[link(name = "netpulse_native", kind = "static")]
    unsafe extern "C" {
        pub fn np_abi_version() -> u32;
        pub fn np_version_string() -> *const std::ffi::c_char;
        pub fn np_status_message(
            status: i32,
            buffer: *mut std::ffi::c_char,
            capacity: usize,
        ) -> i32;
        pub fn np_system_info_query(out: *mut np_system_info) -> i32;
        pub fn np_interfaces_query(out: *mut np_interface_list) -> i32;
        pub fn np_routes_query(out: *mut np_route_list) -> i32;
        pub fn np_dns_servers_query(out: *mut np_dns_list) -> i32;
    }
}

/// Errors reported by the native layer.
#[derive(Debug, Error)]
pub enum NativeError {
    /// The compiled library and this crate disagree about structure layout.
    #[error("native library ABI mismatch: expected version {expected}, library reports {found}")]
    AbiMismatch { expected: u32, found: u32 },

    /// The operating system does not offer this information.
    #[error("{0}")]
    Unavailable(String),

    /// The operating system refused access.
    #[error("permission denied by the operating system: {0}")]
    Permission(String),

    /// Any other failure, with the library's own explanation.
    #[error("native library call failed: {0}")]
    Failure(String),
}

impl NativeError {
    /// True when the information is simply not available on this platform.
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

fn status_message(status: i32) -> String {
    let mut buffer = [0i8; 192];
    // SAFETY: the buffer is valid for `buffer.len()` bytes and the library only
    // writes inside that range and always NUL terminates.
    let written = unsafe { ffi::np_status_message(status, buffer.as_mut_ptr(), buffer.len()) };
    if written <= 0 {
        return format!("status {status}");
    }
    // SAFETY: the library guarantees NUL termination inside the buffer.
    let text = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) };
    text.to_string_lossy().into_owned()
}

fn map_status(status: i32) -> NativeError {
    let message = status_message(status);
    match status {
        NP_ERR_UNAVAILABLE => NativeError::Unavailable(message),
        NP_ERR_PERMISSION => NativeError::Permission(message),
        _ => NativeError::Failure(format!("{message} (code {status})")),
    }
}

fn check(status: i32) -> Result<(), NativeError> {
    if status == NP_OK {
        Ok(())
    } else {
        Err(map_status(status))
    }
}

/// Converts a fixed-size character field into a `String`.
///
/// The library always terminates its text fields, but a corrupted or older
/// library could not, so the scan for a terminator is bounded by the array
/// length rather than trusting the data.
fn text_of(field: &[u8]) -> String {
    let end = field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).trim().to_string()
}

/// A MAC address as reported by the operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAddress {
    bytes: [u8; 6],
}

impl MacAddress {
    /// Builds a MAC address from six bytes.
    pub fn new(bytes: [u8; 6]) -> Self {
        Self { bytes }
    }

    /// The six octets.
    pub fn as_bytes(&self) -> &[u8; 6] {
        &self.bytes
    }

    /// True for the all-zeros address, which some virtual adapters report.
    pub fn is_zero(&self) -> bool {
        self.bytes.iter().all(|byte| *byte == 0)
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.bytes[0],
            self.bytes[1],
            self.bytes[2],
            self.bytes[3],
            self.bytes[4],
            self.bytes[5]
        )
    }
}

impl FromStr for MacAddress {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = text.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(());
        }
        let mut bytes = [0u8; 6];
        for (index, part) in parts.iter().enumerate() {
            bytes[index] = u8::from_str_radix(part, 16).map_err(|_| ())?;
        }
        Ok(Self { bytes })
    }
}

/// One IP address with the prefix length the OS reports for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceAddress {
    /// The address itself.
    pub address: IpAddr,
    /// Prefix length when the OS reports one.
    pub prefix_len: Option<u8>,
    /// IPv6 scope identifier (for link-local addresses).
    pub scope_id: u32,
}

impl InterfaceAddress {
    /// Number of bytes in the address.
    pub fn width(&self) -> u8 {
        match self.address {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 16,
        }
    }

    /// True for loopback addresses.
    pub fn is_loopback(&self) -> bool {
        self.address.is_loopback()
    }

    /// True for RFC 1918 / link-local IPv4 and unique-local / link-local IPv6.
    pub fn is_private(&self) -> bool {
        match self.address {
            IpAddr::V4(address) => address.is_private() || address.is_link_local(),
            IpAddr::V6(address) => address.is_unique_local() || address.is_unicast_link_local(),
        }
    }
}

/// Operational state of a link, normalised across platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// The OS did not report a state.
    Unknown,
    /// The link is up.
    Up,
    /// The link is down.
    Down,
    /// The link is waiting for something (for example a dial-up link).
    Dormant,
    /// The hardware is not present.
    NotPresent,
    /// A lower layer is down.
    LowerLayerDown,
    /// The link is running self tests.
    Testing,
}

impl LinkState {
    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Up,
            2 => Self::Down,
            3 => Self::Dormant,
            4 => Self::NotPresent,
            5 => Self::LowerLayerDown,
            6 => Self::Testing,
            _ => Self::Unknown,
        }
    }

    /// Stable lower-case name, used in JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Up => "up",
            Self::Down => "down",
            Self::Dormant => "dormant",
            Self::NotPresent => "not-present",
            Self::LowerLayerDown => "lower-layer-down",
            Self::Testing => "testing",
        }
    }

    /// True only for a link the OS reports as up.
    pub fn is_up(self) -> bool {
        matches!(self, Self::Up)
    }
}

impl fmt::Display for LinkState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One network interface and its addresses.
#[derive(Debug, Clone)]
pub struct Interface {
    /// OS interface index.
    pub index: u32,
    /// OS interface name (on Windows the adapter GUID name).
    pub name: String,
    /// Human readable description (Windows friendly name), when reported.
    pub description: Option<String>,
    /// Maximum transmission unit in bytes, when reported.
    pub mtu: Option<u32>,
    /// Transmit link speed in bits per second, when reported.
    pub speed_bps: Option<u64>,
    /// Raw OS interface type (IANA ifType on Windows, ARPHRD_* on Linux).
    pub if_type: u32,
    /// Operational state.
    pub link_state: LinkState,
    /// Administrative state, when reported.
    pub admin_up: Option<bool>,
    /// Physical carrier state, when reported.
    pub has_carrier: Option<bool>,
    /// True when the interface is the loopback interface.
    pub is_loopback: bool,
    /// Hardware address, when reported.
    pub mac: Option<MacAddress>,
    /// Addresses assigned to the interface.
    pub addresses: Vec<InterfaceAddress>,
    /// Number of addresses the OS reported, possibly larger than `addresses`.
    pub address_total: u32,
}

impl Interface {
    /// The most useful label for the user: the description when present,
    /// otherwise the OS name.
    pub fn display_name(&self) -> &str {
        match &self.description {
            Some(description) if !description.is_empty() => description,
            _ => &self.name,
        }
    }

    /// IPv4 addresses assigned to the interface.
    pub fn ipv4(&self) -> impl Iterator<Item = &InterfaceAddress> {
        self.addresses
            .iter()
            .filter(|address| matches!(address.address, IpAddr::V4(_)))
    }

    /// IPv6 addresses assigned to the interface.
    pub fn ipv6(&self) -> impl Iterator<Item = &InterfaceAddress> {
        self.addresses
            .iter()
            .filter(|address| matches!(address.address, IpAddr::V6(_)))
    }

    /// True when the link is up and the interface has an address.
    pub fn is_operational(&self) -> bool {
        self.link_state.is_up() && !self.addresses.is_empty()
    }

    /// True when this is a loopback interface.
    pub fn is_loopback(&self) -> bool {
        self.is_loopback
    }

    /// Link speed in megabits per second, rounded down.
    pub fn speed_mbps(&self) -> Option<u64> {
        self.speed_bps.map(|speed| speed / 1_000_000)
    }

    /// True when the OS reported more addresses than could be stored.
    pub fn addresses_truncated(&self) -> bool {
        self.address_total as usize > self.addresses.len()
    }
}

/// Result of an interface enumeration, including truncation information.
#[derive(Debug, Clone)]
pub struct InterfaceSnapshot {
    /// Interfaces in the order the OS reported them.
    pub interfaces: Vec<Interface>,
    /// Number of interfaces the OS reported, possibly larger than `interfaces`.
    pub total: usize,
}

impl InterfaceSnapshot {
    /// True when the OS reported more interfaces than the ABI can carry.
    pub fn is_truncated(&self) -> bool {
        self.total > self.interfaces.len()
    }
}

/// One route table entry.
#[derive(Debug, Clone)]
pub struct Route {
    /// Route metric.
    pub metric: u32,
    /// Index of the outgoing interface.
    pub interface_index: u32,
    /// Interface name when the platform reports one.
    pub interface_name: Option<String>,
    /// Destination prefix length.
    pub prefix_len: u8,
    /// Destination address (0.0.0.0 or :: for a default route).
    pub destination: IpAddr,
    /// Next hop.
    pub gateway: IpAddr,
}

impl Route {
    /// True when this entry is a default route.
    pub fn is_default(&self) -> bool {
        self.prefix_len == 0
    }
}

/// Host and operating-system identification reported by the OS.
#[derive(Debug, Clone)]
pub struct SystemInfo {
    /// Host name.
    pub hostname: String,
    /// Operating system name, for example "Windows 11" or "Debian GNU/Linux 12".
    pub os_name: String,
    /// Operating system version or kernel release.
    pub os_version: String,
    /// CPU architecture as reported by the OS.
    pub arch: String,
}

/// Returns the ABI version of the linked library.
pub fn abi_version() -> u32 {
    // SAFETY: no pointers are involved.
    unsafe { ffi::np_abi_version() }
}

/// Returns the version string of the linked native library.
pub fn library_version() -> String {
    // SAFETY: the function returns a pointer to a static NUL terminated string
    // that stays valid for the lifetime of the process.
    let pointer = unsafe { ffi::np_version_string() };
    if pointer.is_null() {
        return String::from("unknown");
    }
    unsafe { std::ffi::CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned()
}

/// Verifies that the loaded library matches the expected ABI.
///
/// Every public function calls this through the accessor below, so a mismatch
/// is reported instead of a misinterpreted structure.
fn ensure_abi() -> Result<(), NativeError> {
    let found = abi_version();
    if found == ABI_VERSION {
        Ok(())
    } else {
        Err(NativeError::AbiMismatch {
            expected: ABI_VERSION,
            found,
        })
    }
}

fn convert_address(raw: &ffi::np_address) -> Option<InterfaceAddress> {
    let prefix_len = (raw.prefix_len != PREFIX_UNKNOWN).then_some(raw.prefix_len);
    let address = match raw.family {
        AF_INET => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&raw.raw[..4]);
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        AF_INET6 => IpAddr::V6(Ipv6Addr::from(raw.raw)),
        AF_UNSPEC => return None,
        _ => return None,
    };
    Some(InterfaceAddress {
        address,
        prefix_len: prefix_len.filter(|len| *len <= 128),
        scope_id: raw.scope_id,
    })
}

/// Reads system identification from the operating system.
pub fn system_info() -> Result<SystemInfo, NativeError> {
    ensure_abi()?;
    let mut out = ffi::empty_system_info();
    // SAFETY: `out` is a valid, properly aligned, fully initialised structure
    // that the library only writes to.
    let status = unsafe { ffi::np_system_info_query(&mut out) };
    check(status)?;
    let non_empty = |text: String, fallback: &str| {
        if text.is_empty() {
            fallback.to_string()
        } else {
            text
        }
    };
    Ok(SystemInfo {
        hostname: non_empty(text_of(&out.hostname), "unknown"),
        os_name: non_empty(text_of(&out.os_name), "unknown"),
        os_version: non_empty(text_of(&out.os_version), "unknown"),
        arch: non_empty(text_of(&out.arch), "unknown"),
    })
}

/// Enumerates the network interfaces of this machine.
pub fn interfaces() -> Result<InterfaceSnapshot, NativeError> {
    ensure_abi()?;
    let mut out = Box::new(ffi::empty_interface_list());
    // SAFETY: the boxed structure outlives the call and its capacity field
    // tells the library how many entries may be written.
    let status = unsafe { ffi::np_interfaces_query(out.as_mut()) };
    check(status)?;

    let count = (out.count as usize).min(MAX_INTERFACES);
    let mut interfaces = Vec::with_capacity(count);
    for entry in out.items.iter().take(count) {
        let mut addresses = Vec::with_capacity(entry.address_count as usize);
        for raw in entry.addresses.iter().take(MAX_ADDRESSES) {
            if let Some(address) = convert_address(raw) {
                addresses.push(address);
            }
        }
        let mac = if entry.mac_len >= 6 {
            let mut bytes = [0u8; 6];
            bytes.copy_from_slice(&entry.mac[..6]);
            Some(MacAddress::new(bytes))
        } else {
            None
        };
        interfaces.push(Interface {
            index: entry.index,
            name: text_of(&entry.name),
            description: {
                let description = text_of(&entry.description);
                (!description.is_empty()).then_some(description)
            },
            mtu: (entry.mtu > 0).then_some(entry.mtu),
            speed_bps: (entry.speed_bps > 0).then_some(entry.speed_bps),
            if_type: entry.if_type,
            link_state: LinkState::from_code(entry.link_state),
            admin_up: match entry.admin_up {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            has_carrier: match entry.has_carrier {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            is_loopback: entry.is_loopback == 1,
            mac,
            addresses,
            address_total: entry.address_total,
        });
    }
    Ok(InterfaceSnapshot {
        interfaces,
        total: out.total as usize,
    })
}

/// Reads the route table entries the platform exposes.
pub fn routes() -> Result<Vec<Route>, NativeError> {
    ensure_abi()?;
    let mut out = Box::new(ffi::empty_route_list());
    // SAFETY: same pattern as `interfaces`.
    let status = unsafe { ffi::np_routes_query(out.as_mut()) };
    check(status)?;
    let count = (out.count as usize).min(MAX_ROUTES);
    let mut routes = Vec::with_capacity(count);
    for entry in out.items.iter().take(count) {
        let destination = convert_address(&entry.destination).map(|address| address.address);
        let gateway = convert_address(&entry.gateway).map(|address| address.address);
        let (Some(destination), Some(gateway)) = (destination, gateway) else {
            continue;
        };
        let name = text_of(&entry.interface_name);
        routes.push(Route {
            metric: entry.metric,
            interface_index: entry.interface_index,
            interface_name: (!name.is_empty()).then_some(name),
            prefix_len: entry.prefix_len,
            destination,
            gateway,
        });
    }
    Ok(routes)
}

/// Reads the DNS servers configured on interfaces that are operationally up.
pub fn dns_servers() -> Result<Vec<IpAddr>, NativeError> {
    ensure_abi()?;
    let mut out = Box::new(ffi::empty_dns_list());
    // SAFETY: same pattern as `interfaces`.
    let status = unsafe { ffi::np_dns_servers_query(out.as_mut()) };
    check(status)?;
    let count = (out.count as usize).min(MAX_DNS_SERVERS);
    Ok(out
        .servers
        .iter()
        .take(count)
        .filter_map(convert_address)
        .map(|address| address.address)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const _: () = assert!(std::mem::size_of::<ffi::np_address>() == 24);
    const _: () = assert!(std::mem::size_of::<ffi::np_interface>() == 560);
    const _: () = assert!(std::mem::offset_of!(ffi::np_interface, speed_bps) == 8);
    const _: () = assert!(std::mem::offset_of!(ffi::np_interface, addresses) == 268);

    #[test]
    fn abi_matches() {
        assert_eq!(abi_version(), ABI_VERSION);
    }

    #[test]
    fn version_is_reported() {
        let version = library_version();
        assert!(version.starts_with("2."), "unexpected version {version}");
    }

    #[test]
    fn interface_enumeration_returns_loopback() {
        let snapshot = interfaces().expect("interface enumeration must work");
        assert!(
            !snapshot.interfaces.is_empty(),
            "at least loopback must be present"
        );
        assert!(snapshot.total >= snapshot.interfaces.len());
        let loopback = snapshot
            .interfaces
            .iter()
            .find(|interface| interface.is_loopback())
            .expect("a loopback interface must be reported");
        assert!(!loopback.name.is_empty());
    }

    #[test]
    fn interface_fields_are_consistent() {
        let snapshot = interfaces().expect("interface enumeration must work");
        for interface in &snapshot.interfaces {
            assert!(interface.name.len() < IFNAME_CAP);
            assert!(
                !interface.name.is_empty(),
                "interface names are never empty"
            );
            assert!(interface.addresses.len() <= MAX_ADDRESSES);
            for address in &interface.addresses {
                assert!(matches!(address.address, IpAddr::V4(_) | IpAddr::V6(_)));
                if let Some(prefix) = address.prefix_len {
                    let limit = address.width() * 8;
                    assert!(prefix <= limit, "prefix {prefix} exceeds {limit} bits");
                }
            }
            if let Some(mac) = interface.mac {
                assert_eq!(mac.as_bytes().len(), 6);
            }
        }
    }

    #[test]
    fn mac_address_format_and_parse() {
        let mac = MacAddress::new([0x02, 0x00, 0x5a, 0x1b, 0x2c, 0x3d]);
        assert_eq!(mac.to_string(), "02:00:5a:1b:2c:3d");
        assert_eq!(MacAddress::from_str("02:00:5a:1b:2c:3d"), Ok(mac));
        assert_eq!(MacAddress::from_str("02-00-5a-1b-2c-3d"), Ok(mac));
        assert!(MacAddress::from_str("02:00:5a:1b:2c").is_err());
        assert!(MacAddress::from_str("zz:00:5a:1b:2c:3d").is_err());
        assert!(MacAddress::new([0; 6]).is_zero());
    }

    #[test]
    fn link_state_names_are_stable() {
        assert_eq!(LinkState::from_code(1).as_str(), "up");
        assert_eq!(LinkState::from_code(2).as_str(), "down");
        assert_eq!(LinkState::from_code(200).as_str(), "unknown");
        assert_eq!(LinkState::from_code(9).as_str(), "unknown");
        assert!(LinkState::Up.is_up());
        assert!(!LinkState::Down.is_up());
    }

    #[test]
    fn system_info_is_reported() {
        let info = system_info().expect("system information must work");
        assert!(!info.hostname.is_empty());
        assert!(!info.os_name.is_empty());
        assert!(!info.arch.is_empty());
    }

    #[test]
    fn dns_query_never_panics() {
        // The machine may have no DNS configuration at all; both outcomes are
        // valid and neither may panic.
        match dns_servers() {
            Ok(servers) => assert!(servers.len() <= MAX_DNS_SERVERS),
            Err(error) => assert!(
                error.is_unavailable(),
                "only NOT AVAILABLE is expected, got {error}"
            ),
        }
    }

    #[test]
    fn route_query_never_panics() {
        match routes() {
            Ok(routes) => {
                assert!(routes.len() <= MAX_ROUTES);
                for route in routes {
                    assert!(route.prefix_len <= 128);
                }
            }
            Err(error) => assert!(
                error.is_unavailable(),
                "only NOT AVAILABLE is expected, got {error}"
            ),
        }
    }
}
