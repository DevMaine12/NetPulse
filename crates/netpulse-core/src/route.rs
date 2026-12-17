//! Route path diagnostics (traceroute).
//!
//! NetPulse sends ICMP echo requests with an increasing time to live. A router
//! that drops a packet because the TTL expired answers with ICMP type 11, and
//! its address becomes the hop. When the destination answers with an echo reply,
//! the path is complete.
//!
//! # Platform differences
//!
//! * Windows uses `IcmpSendEcho` from the IP Helper API. It is unprivileged and
//!   reports the TTL expiry through the ICMP status code.
//! * Linux uses an ICMP raw socket, which is required because unprivileged ping
//!   sockets do not deliver the "time to live expired" messages that a trace
//!   depends on. That means `CAP_NET_RAW` or root.
//!
//! Routers and firewalls may filter ICMP. A hop that does not answer is reported
//! as silent; it is not labelled as broken.

use std::net::IpAddr;
use std::time::Duration;

use crate::connectivity::ping::{self, PingMethod, Probe, ProbeStatus};
use crate::connectivity::resolve_target;
use crate::error::{CoreError, Result};

/// Number of consecutive silent hops after which a trace stops.
const SILENT_HOP_LIMIT: u8 = 3;

/// Route diagnostics parameters.
#[derive(Debug, Clone)]
pub struct RouteConfig {
    /// Maximum number of hops, 1..=64.
    pub max_hops: u8,
    /// Timeout for one probe.
    pub timeout: Duration,
    /// Probes per hop, 1..=3.
    pub probes_per_hop: u8,
    /// Delay between probes of the same hop.
    pub interval: Duration,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            max_hops: 30,
            timeout: Duration::from_millis(1_200),
            probes_per_hop: 1,
            interval: Duration::from_millis(50),
        }
    }
}

/// One probe of one hop.
#[derive(Debug, Clone)]
pub struct HopProbe {
    /// Round trip time when a message arrived.
    pub rtt: Option<Duration>,
    /// Address that answered, when known.
    pub responder: Option<IpAddr>,
    /// Probe status.
    pub status: ProbeStatus,
}

/// One hop of the path.
#[derive(Debug, Clone)]
pub struct RouteHop {
    /// Time to live used for this hop.
    pub ttl: u8,
    /// Probe results.
    pub probes: Vec<HopProbe>,
}

impl RouteHop {
    /// Distinct responders for this hop.
    pub fn responders(&self) -> Vec<IpAddr> {
        let mut addresses: Vec<IpAddr> = Vec::new();
        for probe in &self.probes {
            if let Some(address) = probe.responder {
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        addresses
    }

    /// Fastest round trip time of this hop.
    pub fn best_rtt(&self) -> Option<Duration> {
        self.probes.iter().filter_map(|probe| probe.rtt).min()
    }

    /// True when at least one probe of this hop produced a message.
    pub fn answered(&self) -> bool {
        self.probes
            .iter()
            .any(|probe| probe.rtt.is_some() || probe.responder.is_some())
    }

    /// True when the destination answered on this hop.
    pub fn reached_destination(&self) -> bool {
        self.probes.iter().any(|probe| probe.status.is_reply())
    }

    /// True when a router reported a TTL expiry.
    pub fn ttl_expired(&self) -> bool {
        self.probes
            .iter()
            .any(|probe| probe.status == ProbeStatus::TtlExpired)
    }
}

/// Why the trace stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The destination answered.
    DestinationReached,
    /// The hop limit was reached.
    HopLimit,
    /// Several consecutive hops did not answer.
    SilentHops,
}

impl StopReason {
    /// Stable label for JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DestinationReached => "destination-reached",
            Self::HopLimit => "hop-limit",
            Self::SilentHops => "silent-hops",
        }
    }

    /// One sentence for a human reader.
    pub fn explanation(self) -> &'static str {
        match self {
            Self::DestinationReached => "the destination answered an echo request",
            Self::HopLimit => "the maximum hop count was reached before the destination answered",
            Self::SilentHops => "several consecutive hops did not answer; routers may filter ICMP",
        }
    }
}

/// Result of a route trace.
#[derive(Debug, Clone)]
pub struct RouteOutcome {
    /// What the user asked for.
    pub target: String,
    /// Address that was traced.
    pub address: IpAddr,
    /// Hops in order.
    pub hops: Vec<RouteHop>,
    /// True when the destination answered.
    pub reached: bool,
    /// Method used.
    pub method: PingMethod,
    /// Why the trace stopped.
    pub stop_reason: StopReason,
}

impl RouteOutcome {
    /// Human readable method description.
    pub fn method_note(&self) -> String {
        self.method.description().to_string()
    }
}

/// Traces the path to `target`.
pub fn trace(target: &str, config: &RouteConfig, prefer_ipv6: bool) -> Result<RouteOutcome> {
    if config.max_hops == 0 || config.max_hops > 64 {
        return Err(CoreError::Other(
            "the hop limit must be between 1 and 64".to_string(),
        ));
    }
    if config.probes_per_hop == 0 || config.probes_per_hop > 3 {
        return Err(CoreError::Other(
            "the probes per hop must be between 1 and 3".to_string(),
        ));
    }
    let resolved = resolve_target(target, prefer_ipv6)?;
    let mut prober = ping::open_route_prober()?;
    let method = prober.method();
    let mut hops: Vec<RouteHop> = Vec::new();
    let mut silent_in_a_row: u8 = 0;
    let mut reached = false;
    let mut stop_reason = StopReason::HopLimit;

    for ttl in 1..=config.max_hops {
        let mut probes: Vec<HopProbe> = Vec::with_capacity(config.probes_per_hop as usize);
        for probe_index in 0..config.probes_per_hop {
            let sequence = (u16::from(ttl) << 4) | u16::from(probe_index);
            let probe: Probe = prober.probe(resolved.address, ttl, config.timeout, sequence);
            probes.push(HopProbe {
                rtt: probe.rtt,
                responder: probe.responder,
                status: probe.status,
            });
            if probe_index + 1 < config.probes_per_hop && !config.interval.is_zero() {
                std::thread::sleep(config.interval);
            }
        }
        let hop = RouteHop { ttl, probes };
        if hop.reached_destination() {
            reached = true;
            silence_guard(hop, &mut hops, &mut silent_in_a_row);
            stop_reason = StopReason::DestinationReached;
            break;
        }
        let answered = hop.answered();
        silence_guard(hop, &mut hops, &mut silent_in_a_row);
        if !answered && silent_in_a_row >= SILENT_HOP_LIMIT {
            stop_reason = StopReason::SilentHops;
            break;
        }
    }

    if !reached && stop_reason != StopReason::SilentHops {
        stop_reason = if hops.iter().any(|hop| hop.ttl_expired()) {
            StopReason::HopLimit
        } else {
            StopReason::SilentHops
        };
    }

    Ok(RouteOutcome {
        target: resolved.input,
        address: resolved.address,
        hops,
        reached,
        method,
        stop_reason,
    })
}

/// Adds a hop and keeps the silent streak counter correct.
fn silence_guard(hop: RouteHop, hops: &mut Vec<RouteHop>, silent_in_a_row: &mut u8) {
    if hop.answered() {
        *silent_in_a_row = 0;
    } else {
        *silent_in_a_row = silent_in_a_row.saturating_add(1);
    }
    hops.push(hop);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(status: ProbeStatus, rtt: Option<Duration>, responder: Option<IpAddr>) -> HopProbe {
        HopProbe {
            rtt,
            responder,
            status,
        }
    }

    #[test]
    fn hop_helpers_aggregate_probes() {
        let hop = RouteHop {
            ttl: 3,
            probes: vec![
                probe(ProbeStatus::Timeout, None, None),
                probe(
                    ProbeStatus::TtlExpired,
                    Some(Duration::from_millis(12)),
                    Some("192.168.1.1".parse().unwrap()),
                ),
                probe(
                    ProbeStatus::TtlExpired,
                    Some(Duration::from_millis(9)),
                    Some("192.168.1.1".parse().unwrap()),
                ),
            ],
        };
        assert!(hop.answered());
        assert!(hop.ttl_expired());
        assert!(!hop.reached_destination());
        assert_eq!(hop.best_rtt(), Some(Duration::from_millis(9)));
        assert_eq!(hop.responders().len(), 1);
    }

    #[test]
    fn stop_reasons_are_stable() {
        assert_eq!(
            StopReason::DestinationReached.as_str(),
            "destination-reached"
        );
        assert_eq!(StopReason::HopLimit.as_str(), "hop-limit");
        assert_eq!(StopReason::SilentHops.as_str(), "silent-hops");
        assert!(!StopReason::SilentHops.explanation().is_empty());
    }

    #[test]
    fn rejects_impossible_limits() {
        let config = RouteConfig {
            max_hops: 0,
            ..RouteConfig::default()
        };
        assert!(trace("127.0.0.1", &config, false).is_err());
        let config = RouteConfig {
            max_hops: 65,
            ..RouteConfig::default()
        };
        assert!(trace("127.0.0.1", &config, false).is_err());
        let config = RouteConfig {
            probes_per_hop: 4,
            ..RouteConfig::default()
        };
        assert!(trace("127.0.0.1", &config, false).is_err());
    }

    #[test]
    fn traces_loopback_when_permitted() {
        let config = RouteConfig {
            max_hops: 4,
            timeout: Duration::from_millis(700),
            probes_per_hop: 1,
            interval: Duration::ZERO,
        };
        match trace("127.0.0.1", &config, false) {
            Ok(outcome) => {
                assert!(!outcome.hops.is_empty());
                assert_eq!(outcome.hops[0].ttl, 1);
                assert!(
                    outcome.reached,
                    "loopback must be reached: {:?}",
                    outcome.stop_reason
                );
                assert_eq!(outcome.stop_reason, StopReason::DestinationReached);
                assert_eq!(outcome.method_note(), outcome.method.description());
                assert_ne!(outcome.method, PingMethod::Unavailable);
            }
            Err(error) => {
                // Unprivileged Linux without CAP_NET_RAW cannot trace. That is a
                // documented limitation, not a test failure.
                assert!(
                    matches!(error, CoreError::Permission(_) | CoreError::Unavailable(_)),
                    "unexpected failure: {error}"
                );
            }
        }
    }
}
