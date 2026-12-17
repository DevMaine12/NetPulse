//! Authorised local network discovery.
//!
//! Scope rules, enforced here and not only in the CLI:
//!
//! * the caller must pass an explicit CIDR,
//! * the network must be entirely inside a non-public IPv4 range,
//! * at most 256 addresses may be probed per run,
//! * the caller must set `authorized` explicitly,
//! * concurrency is capped, and each worker waits between probes.
//!
//! The probe is an ICMP echo request. Optionally a single TCP port is tested and
//! a reverse DNS name is resolved for hosts that answer. A host that does not
//! answer is reported as silent, never as offline, because firewalls and device
//! policy can suppress the reply.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::connectivity::ping::Prober;
use crate::dns::Resolver;
use crate::error::{CoreError, Result};
use crate::net::{Ipv4Network, MAX_DISCOVERY_ADDRESSES};

/// Largest number of concurrent probe workers.
pub const MAX_CONCURRENCY: usize = 32;

/// One discovery request.
///
/// The fields are public so that both the CLI and the TUI build the same
/// request type, but `scan()` re-checks every safety rule.
#[derive(Debug, Clone)]
pub struct DiscoveryRequest {
    /// Network to probe.
    pub network: Ipv4Network,
    /// Timeout for one probe.
    pub timeout: Duration,
    /// Number of concurrent workers.
    pub concurrency: usize,
    /// Delay between probes inside one worker.
    pub interval: Duration,
    /// Optional single TCP port to test on hosts that answer.
    pub port: Option<u16>,
    /// Resolve reverse names for host identification.
    pub identify: bool,
    /// Explicit authorisation. Must be true.
    pub authorized: bool,
}

impl DiscoveryRequest {
    /// Builds a request with conservative defaults.
    pub fn new(network: Ipv4Network) -> Self {
        Self {
            network,
            timeout: Duration::from_millis(800),
            concurrency: 16,
            interval: Duration::from_millis(20),
            port: None,
            identify: true,
            authorized: false,
        }
    }

    /// Validates the request against the safety rules.
    pub fn validate(&self) -> Result<()> {
        if !self.authorized {
            return Err(CoreError::DiscoveryRefused(
                "the authorization flag is not set. Only scan networks you own or have written permission to \
                 assess, and pass the confirmation flag."
                    .to_string(),
            ));
        }
        if !self.network.is_private_scope() {
            return Err(CoreError::DiscoveryRefused(format!(
                "{} is not entirely inside a private or link-local IPv4 range. NetPulse refuses public address \
                 space by default.",
                self.network
            )));
        }
        let addresses = self.network.probe_count();
        if addresses == 0 {
            return Err(CoreError::DiscoveryRefused(
                "the network has no probeable addresses".to_string(),
            ));
        }
        if addresses > u64::from(MAX_DISCOVERY_ADDRESSES) {
            return Err(CoreError::DiscoveryRefused(format!(
                "{} contains {addresses} probeable addresses; the limit is {MAX_DISCOVERY_ADDRESSES} per run",
                self.network
            )));
        }
        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(CoreError::Other(format!(
                "concurrency must be between 1 and {MAX_CONCURRENCY}"
            )));
        }
        if self.timeout < Duration::from_millis(50) || self.timeout > Duration::from_secs(10) {
            return Err(CoreError::Other(
                "the probe timeout must be between 50 ms and 10 s".to_string(),
            ));
        }
        if let Some(port) = self.port {
            if port == 0 {
                return Err(CoreError::Other(
                    "the probe port must be between 1 and 65535".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Result of the optional TCP test on a host that answered ICMP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProbeResult {
    /// The TCP handshake completed.
    Open,
    /// The host refused the connection, so the port is closed.
    Closed,
    /// No definitive answer arrived, for example because of a timeout. The
    /// port state is unknown; it is not reported as closed.
    Unknown,
}

impl TcpProbeResult {
    /// Stable lower-case label used in text and JSON output.
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Unknown => "unknown",
        }
    }
}

/// One responsive host.
#[derive(Debug, Clone)]
pub struct HostObservation {
    /// Address that answered.
    pub address: Ipv4Addr,
    /// Round trip time of the ICMP reply.
    pub rtt: Option<Duration>,
    /// Result of the optional TCP test. `None` when no port was requested.
    pub tcp: Option<TcpProbeResult>,
    /// Reverse DNS name, when one was resolved.
    pub hostname: Option<String>,
}

impl HostObservation {
    /// One line that identifies the host, using only information that was read.
    pub fn identification(&self) -> String {
        match &self.hostname {
            Some(name) => format!("{} ({name})", self.address),
            None => self.address.to_string(),
        }
    }
}

/// Result of a discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryOutcome {
    /// Network that was probed, in CIDR form.
    pub network: String,
    /// Number of addresses the network contains after the network and broadcast
    /// addresses are removed.
    pub address_count: u64,
    /// Number of addresses that were actually probed.
    pub probed: usize,
    /// Responsive hosts, sorted by address.
    pub responders: Vec<HostObservation>,
    /// Wall clock duration of the run.
    pub duration: Duration,
    /// Concurrency that was used.
    pub concurrency: usize,
    /// Notes about partial failures, for example an ICMP facility that was not
    /// available in some workers.
    pub warnings: Vec<String>,
}

impl DiscoveryOutcome {
    /// True when no host answered.
    pub fn is_empty(&self) -> bool {
        self.responders.is_empty()
    }

    /// The sentence NetPulse always shows with a discovery result: no answer is
    /// not proof that a host is offline.
    pub fn limitation_note() -> &'static str {
        "Hosts that did not answer are not necessarily offline: firewalls, host configuration and ICMP rate limits \
         can suppress replies."
    }

    /// True when the optional TCP test was used.
    pub fn used_tcp_probe(&self, port: u16) -> bool {
        self.responders.iter().any(|host| host.tcp.is_some()) && port != 0
    }
}

/// Tests one TCP port on a host that answered ICMP.
fn probe_tcp_port(address: Ipv4Addr, port: u16, timeout: Duration) -> TcpProbeResult {
    let socket = SocketAddr::new(IpAddr::V4(address), port);
    match TcpStream::connect_timeout(&socket, timeout) {
        Ok(stream) => {
            // Close immediately: no application data is sent.
            drop(stream);
            TcpProbeResult::Open
        }
        Err(error) => classify_connect_error(error.kind()),
    }
}

/// Only an explicit refusal proves that a port is closed. Every other error,
/// including a timeout, leaves the port state unknown.
fn classify_connect_error(kind: io::ErrorKind) -> TcpProbeResult {
    if kind == io::ErrorKind::ConnectionRefused {
        TcpProbeResult::Closed
    } else {
        TcpProbeResult::Unknown
    }
}

/// Probes every address of the request network.
pub fn scan(request: &DiscoveryRequest) -> Result<DiscoveryOutcome> {
    request.validate()?;
    let addresses = request.network.probe_addresses();
    if addresses.len() > MAX_DISCOVERY_ADDRESSES as usize {
        return Err(CoreError::DiscoveryRefused(format!(
            "the request would probe {} addresses; the limit is {MAX_DISCOVERY_ADDRESSES}",
            addresses.len()
        )));
    }

    let started = Instant::now();
    let resolver = if request.identify {
        Resolver::system(Duration::from_millis(500)).0
    } else {
        None
    };
    let next_index = AtomicUsize::new(0);
    let workers = request.concurrency.min(addresses.len().max(1));
    let mut results: Vec<HostObservation> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut worker_errors: Vec<String> = Vec::new();
    let mut successful_workers = 0usize;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let addresses = &addresses;
            let next_index = &next_index;
            let resolver = resolver.clone();
            handles.push(
                scope.spawn(move || -> (Vec<HostObservation>, Option<String>) {
                    let mut prober = match Prober::open() {
                        Ok(prober) => prober,
                        Err(error) => return (Vec::new(), Some(error.to_string())),
                    };
                    let mut found: Vec<HostObservation> = Vec::new();
                    let mut sequence: u16 = 1;
                    loop {
                        let index = next_index.fetch_add(1, Ordering::Relaxed);
                        let Some(address) = addresses.get(index) else {
                            break;
                        };
                        let probe =
                            prober.probe(IpAddr::V4(*address), 64, request.timeout, sequence);
                        sequence = sequence.wrapping_add(1).max(1);
                        if probe.status.is_reply() {
                            let tcp = request.port.map(|port| {
                                probe_tcp_port(*address, port, Duration::from_millis(350))
                            });
                            let hostname = resolver.as_ref().and_then(|resolver| {
                                resolver.query_reverse(IpAddr::V4(*address)).ok().and_then(
                                    |outcome| {
                                        outcome.answers.iter().find_map(|answer| {
                                            match &answer.data {
                                                crate::dns::RecordData::Ptr(name) => {
                                                    Some(name.clone())
                                                }
                                                _ => None,
                                            }
                                        })
                                    },
                                )
                            });
                            found.push(HostObservation {
                                address: *address,
                                rtt: probe.rtt,
                                tcp,
                                hostname,
                            });
                        }
                        if !request.interval.is_zero() {
                            std::thread::sleep(request.interval);
                        }
                    }
                    (found, None)
                }),
            );
        }
        for handle in handles {
            match handle.join() {
                Ok((found, error)) => {
                    if error.is_none() {
                        successful_workers += 1;
                    } else if let Some(error) = error {
                        worker_errors.push(error);
                    }
                    results.extend(found);
                }
                Err(_) => worker_errors.push("a probe worker stopped unexpectedly".to_string()),
            }
        }
    });

    if successful_workers == 0 {
        let reason = worker_errors
            .first()
            .cloned()
            .unwrap_or_else(|| "no probe worker could start".to_string());
        return Err(CoreError::Unavailable(format!(
            "discovery could not send ICMP probes: {reason}"
        )));
    }
    if !worker_errors.is_empty() {
        warnings.push(format!(
            "{} of {} probe workers could not run: {}",
            worker_errors.len(),
            workers,
            worker_errors.first().cloned().unwrap_or_default()
        ));
    }

    results.sort_by_key(|host| u32::from(host.address));
    Ok(DiscoveryOutcome {
        network: request.network.to_string(),
        address_count: request.network.probe_count(),
        probed: addresses.len(),
        responders: results,
        duration: started.elapsed(),
        concurrency: workers,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_for(cidr: &str) -> DiscoveryRequest {
        let network = Ipv4Network::parse(cidr).expect("test network");
        DiscoveryRequest::new(network)
    }

    #[test]
    fn refuses_public_space() {
        let mut request = request_for("8.8.8.0/24");
        request.authorized = true;
        let error = request.validate().unwrap_err();
        assert!(matches!(error, CoreError::DiscoveryRefused(_)));
        assert!(error.to_string().contains("private"));
    }

    #[test]
    fn refuses_without_authorisation() {
        let request = request_for("192.168.1.0/24");
        let error = request.validate().unwrap_err();
        assert!(error.to_string().contains("authorization"));
        let error = scan(&request).unwrap_err();
        assert!(matches!(error, CoreError::DiscoveryRefused(_)));
    }

    #[test]
    fn refuses_oversized_networks() {
        let mut request = request_for("192.168.0.0/23");
        request.authorized = true;
        let error = request.validate().unwrap_err();
        assert!(error.to_string().contains("510"));

        let network = Ipv4Network::parse("10.0.0.0/16").unwrap();
        request.network = network;
        let error = request.validate().unwrap_err();
        assert!(error.to_string().contains("limit is 256"));
    }

    #[test]
    fn refuses_impossible_parameters() {
        let mut request = request_for("192.168.1.0/30");
        request.authorized = true;
        request.concurrency = 0;
        assert!(request.validate().is_err());
        request.concurrency = MAX_CONCURRENCY + 1;
        assert!(request.validate().is_err());
        request.concurrency = 4;
        request.timeout = Duration::from_millis(10);
        assert!(request.validate().is_err());
        request.timeout = Duration::from_millis(800);
        request.port = Some(0);
        assert!(request.validate().is_err());
    }

    #[test]
    fn accepts_a_private_network() {
        let mut request = request_for("192.168.1.0/24");
        request.authorized = true;
        request.validate().unwrap();
        let loopback = request_for("127.0.0.1/32");
        let mut loopback_request = loopback.clone();
        loopback_request.authorized = true;
        loopback_request.validate().unwrap();
    }

    #[test]
    fn scans_loopback_only_when_authorised() {
        let mut request = request_for("127.0.0.1/32");
        request.authorized = true;
        request.identify = false;
        request.interval = Duration::ZERO;
        request.concurrency = 1;
        request.timeout = Duration::from_millis(700);
        match scan(&request) {
            Ok(outcome) => {
                assert_eq!(outcome.probed, 1);
                assert_eq!(outcome.network, "127.0.0.1/32");
                assert_eq!(outcome.responders.len(), 1);
                assert_eq!(outcome.responders[0].address, Ipv4Addr::LOCALHOST);
                assert!(outcome.responders[0].rtt.is_some());
                assert!(outcome.warnings.is_empty());
                assert!(!DiscoveryOutcome::limitation_note().is_empty());
            }
            Err(error) => {
                // A sandbox that forbids ICMP must report why, not pretend.
                assert!(
                    matches!(error, CoreError::Unavailable(_) | CoreError::Permission(_)),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn only_a_refusal_proves_that_a_port_is_closed() {
        assert_eq!(
            classify_connect_error(io::ErrorKind::ConnectionRefused),
            TcpProbeResult::Closed
        );
        assert_eq!(
            classify_connect_error(io::ErrorKind::TimedOut),
            TcpProbeResult::Unknown
        );
        assert_eq!(
            classify_connect_error(io::ErrorKind::PermissionDenied),
            TcpProbeResult::Unknown
        );
        assert_eq!(TcpProbeResult::Open.label(), "open");
        assert_eq!(TcpProbeResult::Closed.label(), "closed");
        assert_eq!(TcpProbeResult::Unknown.label(), "unknown");
    }

    #[test]
    fn identification_prefers_the_name() {
        let host = HostObservation {
            address: Ipv4Addr::new(192, 168, 1, 10),
            rtt: None,
            tcp: None,
            hostname: Some("nas.local".to_string()),
        };
        assert_eq!(host.identification(), "192.168.1.10 (nas.local)");
        let unnamed = HostObservation {
            hostname: None,
            ..host
        };
        assert_eq!(unnamed.identification(), "192.168.1.10");
    }
}
