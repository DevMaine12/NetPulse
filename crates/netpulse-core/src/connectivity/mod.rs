//! Connectivity measurements.
//!
//! Two independent tests live here:
//!
//! * `ping` sends ICMP echo requests. On Windows it uses the IP Helper API
//!   (`IcmpSendEcho`, unprivileged). On Linux it prefers an unprivileged ICMP
//!   datagram socket and falls back to a raw socket.
//! * `tcp_check` opens and immediately closes a TCP connection. It never sends
//!   application data.

pub mod ping;
pub mod tcp;

use std::net::{IpAddr, ToSocketAddrs};

use crate::error::{CoreError, Result};

pub use ping::{
    PingConfig, PingMethod, PingOutcome, PingSample, PingStats, ProbeStatus, SampleStatus,
};
pub use tcp::{TcpAttempt, TcpCheckConfig, TcpCheckOutcome};

/// A host name or address that was resolved to at least one address.
#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    /// What the user typed.
    pub input: String,
    /// The address that the probes use.
    pub address: IpAddr,
    /// Every address the resolver returned, in the order it returned them.
    pub addresses: Vec<IpAddr>,
}

impl ResolvedTarget {
    /// True when the resolver returned both IPv4 and IPv6 addresses.
    pub fn is_dual_stack(&self) -> bool {
        self.addresses.iter().any(IpAddr::is_ipv4) && self.addresses.iter().any(IpAddr::is_ipv6)
    }
}

/// Resolves a target for a connectivity test.
///
/// An IP literal is used as-is. A host name is resolved through the operating
/// system resolver, because connectivity tests should follow the same paths the
/// rest of the system uses. DNS diagnostics use the dedicated resolver instead.
pub fn resolve_target(input: &str, prefer_ipv6: bool) -> Result<ResolvedTarget> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Other("the target is empty".to_string()));
    }
    if let Ok(address) = trimmed.parse::<IpAddr>() {
        return Ok(ResolvedTarget {
            input: trimmed.to_string(),
            address,
            addresses: vec![address],
        });
    }
    let mut addresses: Vec<IpAddr> = Vec::new();
    match (trimmed, 0u16).to_socket_addrs() {
        Ok(iter) => {
            for socket in iter {
                let address = socket.ip();
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        Err(error) => {
            return Err(CoreError::Resolution {
                host: trimmed.to_string(),
                message: error.to_string(),
            });
        }
    }
    if addresses.is_empty() {
        return Err(CoreError::Resolution {
            host: trimmed.to_string(),
            message: "the resolver returned no addresses".to_string(),
        });
    }
    let chosen = if prefer_ipv6 {
        addresses
            .iter()
            .find(|address| address.is_ipv6())
            .or_else(|| addresses.first())
    } else {
        addresses
            .iter()
            .find(|address| address.is_ipv4())
            .or_else(|| addresses.first())
    };
    let address = *chosen.expect("the list is not empty");
    Ok(ResolvedTarget {
        input: trimmed.to_string(),
        address,
        addresses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_are_used_directly() {
        let target = resolve_target("192.168.1.1", false).unwrap();
        assert_eq!(target.address, "192.168.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(target.addresses.len(), 1);
        assert_eq!(target.input, "192.168.1.1");
        let v6 = resolve_target("::1", false).unwrap();
        assert!(v6.address.is_ipv6());
    }

    #[test]
    fn preference_only_applies_when_both_families_exist() {
        let v6_only = resolve_target("::1", false).unwrap();
        assert!(v6_only.address.is_ipv6());
        assert!(!v6_only.is_dual_stack());
    }

    #[test]
    fn empty_target_is_rejected() {
        assert!(resolve_target("   ", false).is_err());
    }

    #[test]
    fn localhost_resolves_without_network_access() {
        let target = resolve_target("localhost", false).unwrap();
        assert!(!target.addresses.is_empty());
        assert!(target.address.is_loopback());
    }

    #[test]
    fn unknown_names_produce_a_resolution_error() {
        // `.invalid` is reserved by RFC 2606 and must not resolve.
        let error = resolve_target("netpulse-does-not-exist.invalid", false).unwrap_err();
        assert!(matches!(error, CoreError::Resolution { .. }));
    }
}
