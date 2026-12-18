//! ICMP echo testing.
//!
//! # Methods
//!
//! | Platform | Method | Privileges |
//! |----------|--------|------------|
//! | Windows  | `IcmpSendEcho` / `Icmp6SendEcho2` from the IP Helper API | none |
//! | Linux    | unprivileged ICMP datagram socket (`SOCK_DGRAM` + `IPPROTO_ICMP`) | none when `net.ipv4.ping_group_range` allows it |
//! | Linux    | ICMP raw socket | `CAP_NET_RAW` or root |
//!
//! The outcome always records the method and its limitation, so a report never
//! hides the fact that a measurement came from a less privileged path.
//!
//! # Accuracy
//!
//! Round trip times come from the operating system: the IP Helper API reports
//! milliseconds, and the Unix path measures with `Instant`, which is monotonic.
//! A probe that produced no answer has no duration at all; it is never reported
//! as zero milliseconds.

use std::net::IpAddr;
use std::time::Duration;

use crate::error::{CoreError, Result};

use super::resolve_target;

/// Largest number of probes allowed in one run.
pub const MAX_PROBES: u16 = 50;

/// How ICMP echo was performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingMethod {
    /// Windows IP Helper API.
    WindowsIcmpApi,
    /// Unprivileged ICMP datagram socket (Linux ping socket).
    UnixIcmpDatagram,
    /// ICMP raw socket.
    UnixIcmpRaw,
    /// No ICMP facility is available.
    Unavailable,
}

impl PingMethod {
    /// Stable identifier for JSON output.
    pub fn id(self) -> &'static str {
        match self {
            Self::WindowsIcmpApi => "windows-icmp-api",
            Self::UnixIcmpDatagram => "unix-icmp-datagram",
            Self::UnixIcmpRaw => "unix-icmp-raw",
            Self::Unavailable => "unavailable",
        }
    }

    /// Human readable description, including the privilege requirement.
    pub fn description(self) -> &'static str {
        match self {
            Self::WindowsIcmpApi => "Windows IP Helper API IcmpSendEcho (no elevation needed)",
            Self::UnixIcmpDatagram => "unprivileged ICMP datagram socket",
            Self::UnixIcmpRaw => "ICMP raw socket (requires CAP_NET_RAW or root)",
            Self::Unavailable => "no ICMP echo facility is available",
        }
    }
}

/// Result of one ICMP probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    /// An echo reply arrived.
    Reply,
    /// Nothing arrived before the timeout.
    Timeout,
    /// A router reported that the time to live expired.
    TtlExpired,
    /// The network reported a delivery problem.
    Unreachable(String),
    /// The probe itself failed.
    Failed(String),
}

impl ProbeStatus {
    /// True for an echo reply.
    pub fn is_reply(&self) -> bool {
        matches!(self, Self::Reply)
    }

    /// Stable label for JSON output.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Reply => "reply",
            Self::Timeout => "timeout",
            Self::TtlExpired => "ttl-expired",
            Self::Unreachable(_) => "unreachable",
            Self::Failed(_) => "failed",
        }
    }

    /// Explanation when the status is not a reply.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Unreachable(detail) | Self::Failed(detail) => Some(detail),
            _ => None,
        }
    }
}

/// One probe result, used by both ping and route diagnostics.
#[derive(Debug, Clone)]
pub struct Probe {
    /// Status of the probe.
    pub status: ProbeStatus,
    /// Round trip time when a message arrived.
    pub rtt: Option<Duration>,
    /// Address of the host that answered, when known.
    pub responder: Option<IpAddr>,
}

impl Probe {
    fn timeout() -> Self {
        Self {
            status: ProbeStatus::Timeout,
            rtt: None,
            responder: None,
        }
    }

    fn failed(message: impl Into<String>) -> Self {
        Self {
            status: ProbeStatus::Failed(message.into()),
            rtt: None,
            responder: None,
        }
    }
}

/// One sample in a ping run.
#[derive(Debug, Clone)]
pub struct PingSample {
    /// Sequence number, starting at 1.
    pub sequence: u16,
    /// Status of the probe.
    pub status: ProbeStatus,
    /// Round trip time when a message arrived.
    pub rtt: Option<Duration>,
    /// Host that answered.
    pub responder: Option<IpAddr>,
}

/// Summary of each sample, for the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleStatus {
    /// An echo reply arrived.
    Reply,
    /// Nothing arrived before the timeout.
    Timeout,
    /// A router reported that the time to live expired.
    TtlExpired,
    /// The network reported a delivery problem.
    Unreachable,
    /// The probe itself failed.
    Failed,
}

impl From<&ProbeStatus> for SampleStatus {
    fn from(status: &ProbeStatus) -> Self {
        match status {
            ProbeStatus::Reply => Self::Reply,
            ProbeStatus::Timeout => Self::Timeout,
            ProbeStatus::TtlExpired => Self::TtlExpired,
            ProbeStatus::Unreachable(_) => Self::Unreachable,
            ProbeStatus::Failed(_) => Self::Failed,
        }
    }
}

/// Ping parameters.
#[derive(Debug, Clone)]
pub struct PingConfig {
    /// Number of probes, 1..=50.
    pub count: u16,
    /// Timeout for each probe.
    pub timeout: Duration,
    /// Delay between probes.
    pub interval: Duration,
    /// Time to live for each probe.
    pub max_ttl: u8,
}

impl Default for PingConfig {
    fn default() -> Self {
        Self {
            count: 4,
            timeout: Duration::from_secs(1),
            interval: Duration::from_millis(250),
            max_ttl: 64,
        }
    }
}

/// Latency statistics over the probes that produced a reply.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PingStats {
    /// Number of probes sent.
    pub sent: u16,
    /// Number of replies received.
    pub received: u16,
    /// Fastest reply.
    pub min: Option<Duration>,
    /// Mean reply time.
    pub average: Option<Duration>,
    /// Slowest reply.
    pub max: Option<Duration>,
    /// Population standard deviation of the reply times.
    pub stddev: Option<Duration>,
}

impl PingStats {
    /// Packet loss in percent, rounded to one decimal place.
    pub fn loss_percent(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        let lost = f64::from(self.sent - self.received);
        (lost * 1000.0 / f64::from(self.sent)).round() / 10.0
    }

    /// True when at least one reply arrived.
    pub fn has_reply(&self) -> bool {
        self.received > 0
    }

    /// Computes the statistics from the samples.
    pub fn from_samples(samples: &[PingSample]) -> Self {
        let sent = samples.len() as u16;
        let mut times: Vec<f64> = samples
            .iter()
            .filter(|sample| sample.status.is_reply())
            .filter_map(|sample| sample.rtt)
            .map(|rtt| rtt.as_secs_f64())
            .collect();
        let received = times.len() as u16;
        if times.is_empty() {
            return Self {
                sent,
                received,
                min: None,
                average: None,
                max: None,
                stddev: None,
            };
        }
        times.sort_by(|left, right| left.partial_cmp(right).expect("durations are finite"));
        let min = times[0];
        let max = times[times.len() - 1];
        let mean = times.iter().sum::<f64>() / times.len() as f64;
        let variance = times
            .iter()
            .map(|value| (value - mean).powi(2))
            .sum::<f64>()
            / times.len() as f64;
        Self {
            sent,
            received,
            min: Some(Duration::from_secs_f64(min)),
            average: Some(Duration::from_secs_f64(mean)),
            max: Some(Duration::from_secs_f64(max)),
            stddev: Some(Duration::from_secs_f64(variance.sqrt())),
        }
    }
}

/// Result of a ping run.
#[derive(Debug, Clone)]
pub struct PingOutcome {
    /// What the user asked for.
    pub target: String,
    /// Address that was probed.
    pub address: IpAddr,
    /// Every address the resolver returned.
    pub addresses: Vec<IpAddr>,
    /// Method used.
    pub method: PingMethod,
    /// Samples in order.
    pub samples: Vec<PingSample>,
    /// Statistics over the replies.
    pub stats: PingStats,
    /// True when replies came from more than one address (anycast or load
    /// balancing), which makes the latency figures ambiguous.
    pub mixed_responders: bool,
}

impl PingOutcome {
    /// True when at least one reply arrived.
    pub fn is_reachable(&self) -> bool {
        self.stats.has_reply()
    }

    /// One sentence that describes the measurement method and the privilege
    /// requirement, for reports.
    pub fn method_note(&self) -> String {
        self.method.description().to_string()
    }

    /// Distinct responder addresses.
    pub fn responders(&self) -> Vec<IpAddr> {
        let mut responders: Vec<IpAddr> = Vec::new();
        for sample in &self.samples {
            if let Some(address) = sample.responder {
                if !responders.contains(&address) {
                    responders.push(address);
                }
            }
        }
        responders
    }
}

/// Sends ICMP echo requests to `target`.
pub fn ping(target: &str, config: &PingConfig, prefer_ipv6: bool) -> Result<PingOutcome> {
    if config.count == 0 || config.count > MAX_PROBES {
        return Err(CoreError::Other(format!(
            "probe count must be between 1 and {MAX_PROBES}"
        )));
    }
    let resolved = resolve_target(target, prefer_ipv6)?;
    let mut prober = Prober::open()?;
    let mut samples = Vec::with_capacity(config.count as usize);
    for index in 0..config.count {
        let probe = prober.probe(resolved.address, config.max_ttl, config.timeout, index + 1);
        samples.push(PingSample {
            sequence: index + 1,
            status: probe.status,
            rtt: probe.rtt,
            responder: probe.responder,
        });
        if index + 1 < config.count && !config.interval.is_zero() {
            std::thread::sleep(config.interval);
        }
    }
    let stats = PingStats::from_samples(&samples);
    let mut responders = samples.iter().filter_map(|sample| sample.responder);
    let first = responders.next();
    let mixed = responders.any(|address| Some(address) != first);
    Ok(PingOutcome {
        target: resolved.input,
        address: resolved.address,
        addresses: resolved.addresses,
        method: prober.method(),
        samples,
        stats,
        mixed_responders: mixed,
    })
}

/// Opens the best available ICMP facility for route diagnostics.
///
/// Route diagnostics need to observe "time to live expired" messages, which the
/// unprivileged Linux ping socket does not deliver, so the Unix path insists on a
/// raw socket.
pub(crate) fn open_route_prober() -> Result<Prober> {
    Prober::open_for_route()
}

/* ------------------------------------------------------------------------- */
/* Platform implementations                                                  */
/* ------------------------------------------------------------------------- */

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use std::time::Duration;

    use super::{Probe, ProbeStatus};

    #[repr(C)]
    struct IcmpOptions {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[repr(C)]
    struct SockAddrIn6 {
        family: u16,
        port: u16,
        flow_info: u32,
        address: [u8; 16],
        scope_id: u32,
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn Icmp6CreateFile() -> *mut c_void;
        fn IcmpCloseHandle(handle: *mut c_void) -> i32;
        fn IcmpSendEcho(
            handle: *mut c_void,
            destination: u32,
            request: *const u8,
            request_size: u16,
            options: *const IcmpOptions,
            reply: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn Icmp6SendEcho2(
            handle: *mut c_void,
            event: *mut c_void,
            apc: *const c_void,
            context: *mut c_void,
            source: *const SockAddrIn6,
            destination: *const SockAddrIn6,
            request: *const u8,
            request_size: u16,
            options: *const IcmpOptions,
            reply: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn GetLastError() -> u32;
    }

    /// Windows IP Helper status codes, from ipexport.h.
    const IP_SUCCESS: u32 = 0;
    const IP_REQ_TIMED_OUT: u32 = 11010;
    const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;

    fn status_text(code: u32) -> String {
        let text = match code {
            11002 => "destination network unreachable",
            11003 => "destination host unreachable",
            11004 => "destination protocol unreachable",
            11005 => "destination port unreachable",
            11006 => "no resources",
            11007 => "bad option",
            11008 => "hardware error",
            11009 => "packet too big",
            11011 => "bad request",
            11012 => "bad route",
            11014 => "time to live expired during reassembly",
            11015 => "parameter problem",
            11016 => "source quench",
            11017 => "option too big",
            11018 => "bad destination",
            other => return format!("ICMP error {other}"),
        };
        format!("{text} (ICMP error {code})")
    }

    struct Handle {
        raw: *mut c_void,
    }

    impl Handle {
        fn create(ipv6: bool) -> Option<Self> {
            // SAFETY: both entry points only allocate the ICMP handle.
            let raw = unsafe {
                if ipv6 {
                    Icmp6CreateFile()
                } else {
                    IcmpCreateFile()
                }
            };
            if raw.is_null() || raw as isize == -1 {
                None
            } else {
                Some(Self { raw })
            }
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from IcmpCreateFile/Icmp6CreateFile and is
            // closed exactly once.
            unsafe {
                IcmpCloseHandle(self.raw);
            }
        }
    }

    /// Sends ICMP echo requests through the Windows IP Helper API.
    pub(crate) struct Prober {
        v4: Option<Handle>,
        v6: Option<Handle>,
    }

    impl Prober {
        pub(crate) fn open() -> crate::error::Result<Self> {
            let v4 = Handle::create(false);
            if v4.is_none() {
                return Err(crate::error::CoreError::Unavailable(
                    "the Windows IP Helper API could not create an ICMP handle".to_string(),
                ));
            }
            Ok(Self { v4, v6: None })
        }

        pub(crate) fn open_for_route() -> crate::error::Result<Self> {
            Self::open()
        }

        pub(crate) fn method(&self) -> super::PingMethod {
            super::PingMethod::WindowsIcmpApi
        }

        pub(crate) fn probe(
            &mut self,
            address: std::net::IpAddr,
            ttl: u8,
            timeout: Duration,
            sequence: u16,
        ) -> Probe {
            match address {
                std::net::IpAddr::V4(v4) => self.probe_v4(v4, ttl, timeout, sequence),
                std::net::IpAddr::V6(v6) => self.probe_v6(v6, ttl, timeout, sequence),
            }
        }

        fn probe_v4(
            &mut self,
            address: Ipv4Addr,
            ttl: u8,
            timeout: Duration,
            sequence: u16,
        ) -> Probe {
            let Some(handle) = &self.v4 else {
                return Probe::failed("the ICMP handle is not open");
            };
            let mut request = [0u8; 8];
            for (index, byte) in request.iter_mut().enumerate() {
                *byte = (sequence as u8).wrapping_mul(7).wrapping_add(index as u8);
            }
            let options = IcmpOptions {
                ttl,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: ptr::null_mut(),
            };
            let mut reply = [0u64; 80];
            let timeout_ms = clamp_timeout(timeout);
            // IPAddr is an IPv4 address in network byte order. Building it with
            // from_ne_bytes stores the octets in wire order, which is what the
            // API expects; using from_be_bytes would byte-swap the address and
            // send the probe to a different host.
            let destination = u32::from_ne_bytes(address.octets());
            // SAFETY: every pointer refers to a live local buffer whose size is
            // passed to the API, and the call is synchronous.
            let count = unsafe {
                IcmpSendEcho(
                    handle.raw,
                    destination,
                    request.as_ptr(),
                    request.len() as u16,
                    &options,
                    reply.as_mut_ptr() as *mut u8,
                    (reply.len() * std::mem::size_of::<u64>()) as u32,
                    timeout_ms,
                )
            };
            if count == 0 {
                // SAFETY: GetLastError has no preconditions.
                let code = unsafe { GetLastError() };
                if code == 0 || code == IP_REQ_TIMED_OUT {
                    return Probe::timeout();
                }
                return Probe::failed(format!("IcmpSendEcho failed: {}", status_text(code)));
            }
            let bytes = reply.as_ptr() as *const u8;
            // ICMP_ECHO_REPLY layout: Address, Status, RoundTripTime, DataSize,
            // Reserved, Data, Options. Only the first three fields are read.
            // SAFETY: the API wrote at least one reply structure into the buffer.
            let address_octets = unsafe { [*bytes, *bytes.add(1), *bytes.add(2), *bytes.add(3)] };
            // SAFETY: same buffer, fixed offsets inside the structure.
            let status = unsafe {
                u32::from_ne_bytes([*bytes.add(4), *bytes.add(5), *bytes.add(6), *bytes.add(7)])
            };
            // SAFETY: same buffer, fixed offsets inside the structure.
            let rtt_ms = unsafe {
                u32::from_ne_bytes([*bytes.add(8), *bytes.add(9), *bytes.add(10), *bytes.add(11)])
            };
            // Address holds the reporting host in network byte order, so the
            // four bytes are the address octets in order.
            let reported = Ipv4Addr::new(
                address_octets[0],
                address_octets[1],
                address_octets[2],
                address_octets[3],
            );
            let responder = Some(std::net::IpAddr::V4(if reported.is_unspecified() {
                address
            } else {
                reported
            }));
            match status {
                IP_SUCCESS => Probe {
                    status: ProbeStatus::Reply,
                    rtt: Some(Duration::from_millis(u64::from(rtt_ms))),
                    responder,
                },
                IP_TTL_EXPIRED_TRANSIT => Probe {
                    status: ProbeStatus::TtlExpired,
                    rtt: Some(Duration::from_millis(u64::from(rtt_ms))),
                    responder,
                },
                IP_REQ_TIMED_OUT => Probe::timeout(),
                other => Probe {
                    status: ProbeStatus::Unreachable(status_text(other)),
                    rtt: Some(Duration::from_millis(u64::from(rtt_ms))),
                    responder,
                },
            }
        }

        fn probe_v6(
            &mut self,
            address: Ipv6Addr,
            ttl: u8,
            timeout: Duration,
            sequence: u16,
        ) -> Probe {
            if self.v6.is_none() {
                self.v6 = Handle::create(true);
            }
            let Some(handle) = &self.v6 else {
                return Probe::failed("the ICMPv6 handle could not be created");
            };
            let mut request = [0u8; 8];
            for (index, byte) in request.iter_mut().enumerate() {
                *byte = (sequence as u8).wrapping_mul(11).wrapping_add(index as u8);
            }
            let options = IcmpOptions {
                ttl,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: ptr::null_mut(),
            };
            let source = SockAddrIn6 {
                family: 23,
                port: 0,
                flow_info: 0,
                address: [0u8; 16],
                scope_id: 0,
            };
            let destination = SockAddrIn6 {
                family: 23,
                port: 0,
                flow_info: 0,
                address: address.octets(),
                scope_id: 0,
            };
            let mut reply = [0u64; 80];
            let timeout_ms = clamp_timeout(timeout);
            // SAFETY: all pointers are valid for the duration of the synchronous
            // call; the event argument is null, which makes the call blocking.
            let count = unsafe {
                Icmp6SendEcho2(
                    handle.raw,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null_mut(),
                    &source,
                    &destination,
                    request.as_ptr(),
                    request.len() as u16,
                    &options,
                    reply.as_mut_ptr() as *mut u8,
                    (reply.len() * std::mem::size_of::<u64>()) as u32,
                    timeout_ms,
                )
            };
            if count == 0 {
                // SAFETY: GetLastError has no preconditions.
                let code = unsafe { GetLastError() };
                if code == 0 || code == IP_REQ_TIMED_OUT {
                    return Probe::timeout();
                }
                return Probe::failed(format!("Icmp6SendEcho2 failed: {}", status_text(code)));
            }
            let bytes = reply.as_ptr() as *const u8;
            // ICMPV6_ECHO_REPLY starts with an IPV6_ADDRESS_EX, then Status and
            // RoundTripTime. The Windows SDK wraps IPV6_ADDRESS_EX in
            // pshpack1.h, so it is byte-packed: sin6_port (0..2), sin6_flowinfo
            // (2..6), sin6_addr[8] (6..22) and sin6_scope_id (22..26). The
            // 26-byte structure is followed by 2 bytes of padding, then Status
            // at 28 and RoundTripTime at 32. The reply address is the 16 bytes
            // at offset 6.
            // SAFETY: the API wrote one reply structure into the buffer.
            let status = unsafe {
                u32::from_ne_bytes([
                    *bytes.add(28),
                    *bytes.add(29),
                    *bytes.add(30),
                    *bytes.add(31),
                ])
            };
            // SAFETY: same buffer, fixed offsets inside the structure.
            let rtt_ms = unsafe {
                u32::from_ne_bytes([
                    *bytes.add(32),
                    *bytes.add(33),
                    *bytes.add(34),
                    *bytes.add(35),
                ])
            };
            // SAFETY: the address field is 16 bytes at offset 6.
            let mut octets = [0u8; 16];
            unsafe {
                ptr::copy_nonoverlapping(bytes.add(6), octets.as_mut_ptr(), 16);
            }
            let reported = Ipv6Addr::from(octets);
            let responder = Some(std::net::IpAddr::V6(if reported.is_unspecified() {
                address
            } else {
                reported
            }));
            match status {
                IP_SUCCESS => Probe {
                    status: ProbeStatus::Reply,
                    rtt: Some(Duration::from_millis(u64::from(rtt_ms))),
                    responder,
                },
                IP_TTL_EXPIRED_TRANSIT => Probe {
                    status: ProbeStatus::TtlExpired,
                    rtt: Some(Duration::from_millis(u64::from(rtt_ms))),
                    responder,
                },
                IP_REQ_TIMED_OUT => Probe::timeout(),
                other => Probe {
                    status: ProbeStatus::Unreachable(status_text(other)),
                    rtt: Some(Duration::from_millis(u64::from(rtt_ms))),
                    responder,
                },
            }
        }
    }

    fn clamp_timeout(timeout: Duration) -> u32 {
        let millis = timeout.as_millis();
        if millis == 0 {
            return 1;
        }
        if millis > u128::from(u32::MAX) {
            u32::MAX
        } else {
            millis as u32
        }
    }
}

#[cfg(unix)]
mod platform {
    use std::io;
    use std::mem::MaybeUninit;
    use std::net::{IpAddr, SocketAddr};
    use std::time::{Duration, Instant};

    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    use super::{Probe, ProbeStatus};
    use crate::error::{CoreError, Result};

    /// Sends ICMP echo requests through a Linux socket.
    pub(crate) struct Prober {
        socket: Socket,
        method: super::PingMethod,
        ident: u16,
    }

    impl Prober {
        pub(crate) fn open() -> Result<Self> {
            // An unprivileged ICMP datagram socket is tried first so that the
            // common case works without root.
            match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
                Ok(socket) => Ok(Self {
                    socket,
                    method: super::PingMethod::UnixIcmpDatagram,
                    ident: 0,
                }),
                Err(datagram_error) => {
                    match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)) {
                        Ok(socket) => Ok(Self {
                            socket,
                            method: super::PingMethod::UnixIcmpRaw,
                            ident: (std::process::id() & 0xFFFF) as u16,
                        }),
                        Err(raw_error) => Err(permission_error(datagram_error, raw_error)),
                    }
                }
            }
        }

        pub(crate) fn open_for_route() -> Result<Self> {
            match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)) {
                Ok(socket) => Ok(Self {
                    socket,
                    method: super::PingMethod::UnixIcmpRaw,
                    ident: (std::process::id() & 0xFFFF) as u16,
                }),
                Err(error) => Err(permission_error(
                    io::Error::from(io::ErrorKind::PermissionDenied),
                    error,
                )),
            }
        }

        pub(crate) fn method(&self) -> super::PingMethod {
            self.method
        }

        pub(crate) fn probe(
            &mut self,
            address: IpAddr,
            ttl: u8,
            timeout: Duration,
            sequence: u16,
        ) -> Probe {
            let IpAddr::V4(v4) = address else {
                return Probe::failed("ICMP echo over IPv6 is not implemented on this platform");
            };
            if let Err(error) = self.socket.set_ttl(u32::from(ttl)) {
                return Probe::failed(format!("could not set the time to live: {error}"));
            }
            let raw = self.method == super::PingMethod::UnixIcmpRaw;
            let mut packet = [0u8; 16];
            packet[0] = 8; // echo request
            packet[4..6].copy_from_slice(&self.ident.to_be_bytes());
            packet[6..8].copy_from_slice(&sequence.to_be_bytes());
            for (index, byte) in packet[8..].iter_mut().enumerate() {
                *byte = (sequence as u8).wrapping_add(index as u8);
            }
            if raw {
                let sum = checksum(&packet);
                packet[2..4].copy_from_slice(&sum.to_be_bytes());
            }
            let started = Instant::now();
            let destination = SockAddr::from(SocketAddr::new(IpAddr::V4(v4), 0));
            if let Err(error) = self.socket.send_to(&packet, &destination) {
                return Probe::failed(format!("could not send the ICMP echo request: {error}"));
            }
            let deadline = started + timeout;
            let mut buffer = [MaybeUninit::<u8>::uninit(); 1500];
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Probe::timeout();
                }
                if let Err(error) = self.socket.set_read_timeout(Some(remaining)) {
                    return Probe::failed(format!("could not set the receive timeout: {error}"));
                }
                match self.socket.recv_from(&mut buffer) {
                    Ok((length, from)) => {
                        // SAFETY: recv_from initialised the first `length` bytes.
                        let bytes = unsafe {
                            std::slice::from_raw_parts(
                                buffer.as_ptr() as *const u8,
                                length.min(buffer.len()),
                            )
                        };
                        let sender = from.as_socket().map(|address| address.ip());
                        if let Some(probe) =
                            interpret(bytes, sender, self.ident, sequence, raw, started)
                        {
                            return probe;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Probe::timeout();
                    }
                    Err(error) => {
                        return Probe::failed(format!("could not receive the ICMP reply: {error}"));
                    }
                }
            }
        }
    }

    fn permission_error(datagram: io::Error, raw: io::Error) -> CoreError {
        let message = format!(
            "ICMP echo is not permitted on this system (ICMP datagram socket: {datagram}; ICMP raw socket: {raw}). \
             On Linux, allow unprivileged ping sockets (net.ipv4.ping_group_range) or run NetPulse with CAP_NET_RAW."
        );
        if raw.kind() == io::ErrorKind::PermissionDenied
            || datagram.kind() == io::ErrorKind::PermissionDenied
        {
            CoreError::Permission(message)
        } else {
            CoreError::Unavailable(message)
        }
    }

    /// Returns the ICMP message that follows the IPv4 header of a raw socket
    /// datagram. Returns `None` when the datagram is too short or is not IPv4.
    fn icmp_payload_from_raw(datagram: &[u8]) -> Option<&[u8]> {
        if datagram.len() < 20 || datagram[0] >> 4 != 4 {
            return None;
        }
        let header_len = usize::from(datagram[0] & 0x0F) * 4;
        if header_len < 20 || datagram.len() <= header_len {
            return None;
        }
        Some(&datagram[header_len..])
    }

    /// Internet checksum over the ICMP message (RFC 1071).
    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += u32::from(word);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Interprets one received ICMP message.
    ///
    /// Returns `None` when the message is not the reply to this probe, so the
    /// caller keeps waiting until its own deadline.
    fn interpret(
        bytes: &[u8],
        sender: Option<IpAddr>,
        ident: u16,
        sequence: u16,
        raw: bool,
        started: Instant,
    ) -> Option<Probe> {
        // A raw ICMP socket returns the IPv4 header in front of the ICMP
        // message. An unprivileged ICMP datagram socket returns the message
        // alone. Strip the header so both paths parse the same fields.
        let bytes = if raw {
            icmp_payload_from_raw(bytes)?
        } else {
            bytes
        };
        if bytes.len() < 8 {
            return None;
        }
        match bytes[0] {
            0 => {
                let message_ident = u16::from_be_bytes([bytes[4], bytes[5]]);
                let message_sequence = u16::from_be_bytes([bytes[6], bytes[7]]);
                // Unprivileged ping sockets rewrite the identifier, so only the
                // sequence number is reliable there.
                if message_sequence != sequence {
                    return None;
                }
                if raw && message_ident != ident {
                    return None;
                }
                Some(Probe {
                    status: ProbeStatus::Reply,
                    rtt: Some(started.elapsed()),
                    responder: sender,
                })
            }
            11 => Some(Probe {
                status: ProbeStatus::TtlExpired,
                rtt: Some(started.elapsed()),
                responder: sender,
            }),
            3 => {
                let code = bytes[1];
                let text = match code {
                    0 => "destination network unreachable".to_string(),
                    1 => "destination host unreachable".to_string(),
                    3 => "destination port unreachable".to_string(),
                    4 => "fragmentation needed".to_string(),
                    13 => "communication administratively prohibited".to_string(),
                    other => format!("ICMP unreachable (code {other})"),
                };
                Some(Probe {
                    status: ProbeStatus::Unreachable(text),
                    rtt: Some(started.elapsed()),
                    responder: sender,
                })
            }
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn raw_replies_skip_the_ipv4_header() {
            // 20-byte IPv4 header (version 4, IHL 5) + 8-byte ICMP echo reply
            // with identifier 0 and sequence 7.
            let mut datagram = vec![0u8; 28];
            datagram[0] = 0x45;
            datagram[27] = 7;
            let payload = icmp_payload_from_raw(&datagram).expect("payload after the header");
            assert_eq!(payload.len(), 8);
            let probe = interpret(&datagram, None, 0, 7, true, Instant::now())
                .expect("the reply matches the probe");
            assert!(probe.status.is_reply());
            assert!(
                interpret(&datagram, None, 1, 7, true, Instant::now()).is_none(),
                "a raw reply with another identifier must be ignored"
            );
            assert!(icmp_payload_from_raw(&datagram[..12]).is_none());
            let mut with_options = vec![0u8; 32];
            with_options[0] = 0x46;
            with_options[31] = 9;
            let probe = interpret(&with_options, None, 0, 9, true, Instant::now())
                .expect("a header with options is skipped too");
            assert!(probe.status.is_reply());
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod platform {
    use std::net::IpAddr;
    use std::time::Duration;

    use super::{Probe, ProbeStatus};

    pub(crate) struct Prober;

    impl Prober {
        pub(crate) fn open() -> crate::error::Result<Self> {
            Err(crate::error::CoreError::Unavailable(
                "ICMP echo is not implemented on this operating system".to_string(),
            ))
        }

        pub(crate) fn open_for_route() -> crate::error::Result<Self> {
            Self::open()
        }

        pub(crate) fn method(&self) -> super::PingMethod {
            super::PingMethod::Unavailable
        }

        pub(crate) fn probe(
            &mut self,
            _address: IpAddr,
            _ttl: u8,
            _timeout: Duration,
            _sequence: u16,
        ) -> Probe {
            Probe {
                status: ProbeStatus::Failed("unavailable".to_string()),
                rtt: None,
                responder: None,
            }
        }
    }
}

pub(crate) use platform::Prober;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn probes_loopback() {
        let config = PingConfig {
            count: 2,
            timeout: Duration::from_millis(1_500),
            interval: Duration::from_millis(10),
            max_ttl: 64,
        };
        let outcome = match ping("127.0.0.1", &config, false) {
            Ok(outcome) => outcome,
            Err(error) => {
                // A host that does not permit ICMP sockets must report why it
                // failed. That is a documented limitation, not a test failure.
                assert!(
                    matches!(error, CoreError::Permission(_) | CoreError::Unavailable(_)),
                    "unexpected failure: {error}"
                );
                return;
            }
        };
        assert_eq!(outcome.samples.len(), 2);
        assert_eq!(outcome.samples[0].sequence, 1);
        assert_eq!(outcome.address, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(
            outcome.is_reachable(),
            "loopback must answer: {:?}",
            outcome.samples
        );
        assert_eq!(outcome.stats.received, 2);
        assert_eq!(outcome.stats.loss_percent(), 0.0);
        assert!(outcome.stats.average.unwrap() < Duration::from_millis(50));
        assert_eq!(outcome.responders(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert_eq!(outcome.method_note(), outcome.method.description());
        assert!(
            outcome.stats.average.unwrap() < Duration::from_millis(5),
            "a loopback reply must come back in well under 5 ms: {:?}",
            outcome.stats.average
        );
        assert_ne!(outcome.method, PingMethod::Unavailable);
    }

    #[test]
    fn probes_ipv6_loopback_with_the_real_responder() {
        let config = PingConfig {
            count: 1,
            timeout: Duration::from_millis(1_500),
            interval: Duration::from_millis(10),
            max_ttl: 64,
        };
        let outcome = match ping("::1", &config, true) {
            Ok(outcome) => outcome,
            Err(error) => {
                // A host without an IPv6 loopback must report why it failed.
                assert!(
                    matches!(
                        error,
                        crate::error::CoreError::Unavailable(_)
                            | crate::error::CoreError::Permission(_)
                            | crate::error::CoreError::Resolution { .. }
                    ),
                    "unexpected error: {error}"
                );
                return;
            }
        };
        assert_eq!(outcome.address, IpAddr::V6(Ipv6Addr::LOCALHOST));
        if outcome.is_reachable() {
            assert_eq!(
                outcome.responders(),
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
                "the responder must be the address that was probed"
            );
        }
    }

    #[test]
    fn statistics_ignore_failed_samples() {
        let samples = vec![
            PingSample {
                sequence: 1,
                status: ProbeStatus::Reply,
                rtt: Some(Duration::from_millis(10)),
                responder: None,
            },
            PingSample {
                sequence: 2,
                status: ProbeStatus::Timeout,
                rtt: None,
                responder: None,
            },
            PingSample {
                sequence: 3,
                status: ProbeStatus::Reply,
                rtt: Some(Duration::from_millis(20)),
                responder: None,
            },
        ];
        let stats = PingStats::from_samples(&samples);
        assert_eq!(stats.sent, 3);
        assert_eq!(stats.received, 2);
        assert_eq!(stats.min, Some(Duration::from_millis(10)));
        assert_eq!(stats.max, Some(Duration::from_millis(20)));
        assert_eq!(stats.average, Some(Duration::from_millis(15)));
        assert_eq!(stats.stddev, Some(Duration::from_millis(5)));
        assert_eq!(stats.loss_percent(), 33.3);
    }

    #[test]
    fn no_replies_produce_no_timings() {
        let samples = vec![PingSample {
            sequence: 1,
            status: ProbeStatus::Timeout,
            rtt: None,
            responder: None,
        }];
        let stats = PingStats::from_samples(&samples);
        assert_eq!(stats.received, 0);
        assert!(stats.average.is_none());
        assert_eq!(stats.loss_percent(), 100.0);
        assert!(!stats.has_reply());
    }

    #[test]
    fn rejects_impossible_probe_counts() {
        let config = PingConfig {
            count: 0,
            ..PingConfig::default()
        };
        assert!(ping("127.0.0.1", &config, false).is_err());
        let config = PingConfig {
            count: MAX_PROBES + 1,
            ..PingConfig::default()
        };
        assert!(ping("127.0.0.1", &config, false).is_err());
    }

    #[test]
    fn method_labels_are_stable() {
        assert_eq!(PingMethod::WindowsIcmpApi.id(), "windows-icmp-api");
        assert_eq!(PingMethod::UnixIcmpRaw.id(), "unix-icmp-raw");
        assert!(
            PingMethod::UnixIcmpRaw
                .description()
                .contains("CAP_NET_RAW")
        );
        assert_eq!(ProbeStatus::Reply.label(), "reply");
        assert_eq!(ProbeStatus::Unreachable("x".into()).detail(), Some("x"));
        assert!(ProbeStatus::Reply.detail().is_none());
        assert_eq!(
            SampleStatus::from(&ProbeStatus::TtlExpired),
            SampleStatus::TtlExpired
        );
    }
}
