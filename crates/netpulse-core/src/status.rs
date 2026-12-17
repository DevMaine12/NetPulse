//! Network status: the union of everything the operating system reports about
//! the local network, plus a note for every fact that could not be read.
//!
//! `gather()` never fails. A machine with no route table or no DNS configuration
//! still produces a status object; the missing part is marked as unavailable so
//! that the CLI can show the difference between "not configured" and "not
//! available on this platform".

use std::net::IpAddr;

use netpulse_native::Route;

use crate::interfaces;
use crate::time;

/// Whether a piece of information could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// The operating system reported the information.
    Available,
    /// The information is not available, with the reason.
    Unavailable(String),
}

impl Availability {
    /// True when the information was read.
    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    /// The reason for an unavailable value.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Available => None,
            Self::Unavailable(reason) => Some(reason),
        }
    }

    /// Stable label for JSON output.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

/// Snapshot of the local network configuration.
#[derive(Debug, Clone)]
pub struct NetworkStatus {
    /// Host and operating system identification.
    pub system: netpulse_native::SystemInfo,
    /// All interfaces.
    pub snapshot: interfaces::InterfaceSnapshot,
    /// Availability of the interface table.
    pub interfaces_availability: Availability,
    /// Default routes (prefix length 0) when the platform exposes them.
    pub default_routes: Vec<Route>,
    /// Availability of the route table.
    pub routes_availability: Availability,
    /// Configured DNS servers.
    pub dns_servers: Vec<IpAddr>,
    /// Availability of the DNS server list.
    pub dns_availability: Availability,
    /// RFC 3339 time of collection.
    pub collected_at: String,
    /// Availability of the host and operating system identification.
    pub system_availability: Availability,
}

impl NetworkStatus {
    /// Gateways from the default routes, ignoring unspecified addresses.
    pub fn gateways(&self) -> Vec<IpAddr> {
        self.default_routes
            .iter()
            .filter(|route| route.is_default())
            .map(|route| route.gateway)
            .filter(|gateway| !gateway.is_unspecified())
            .collect()
    }

    /// The interface NetPulse considers primary, if any.
    pub fn primary_interface(&self) -> Option<&interfaces::Interface> {
        interfaces::primary(&self.snapshot, &self.default_routes)
    }

    /// Interfaces the OS reports as up with at least one address.
    pub fn operational_interfaces(&self) -> Vec<&interfaces::Interface> {
        interfaces::operational(&self.snapshot)
    }

    /// True when at least one non-loopback interface is up and has an IPv4
    /// address.
    pub fn has_local_ipv4(&self) -> bool {
        self.snapshot
            .interfaces
            .iter()
            .filter(|interface| !interface.is_loopback())
            .any(|interface| interface.ipv4().next().is_some() && interface.link_state.is_up())
    }

    /// True when a default gateway is configured.
    pub fn has_default_gateway(&self) -> bool {
        !self.gateways().is_empty()
    }

    /// Warnings for facts that could not be read.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(reason) = self.system_availability.reason() {
            warnings.push(format!("system information unavailable: {reason}"));
        }
        if let Some(reason) = self.interfaces_availability.reason() {
            warnings.push(format!("interface table unavailable: {reason}"));
        }
        if let Some(reason) = self.routes_availability.reason() {
            warnings.push(format!("route table unavailable: {reason}"));
        }
        if let Some(reason) = self.dns_availability.reason() {
            warnings.push(format!("DNS server list unavailable: {reason}"));
        }
        if self.snapshot.is_truncated() {
            warnings.push(format!(
                "{} interfaces exist but only {} fit in the native buffer",
                self.snapshot.total,
                self.snapshot.interfaces.len()
            ));
        }
        warnings
    }
}

fn unknown_system_info() -> netpulse_native::SystemInfo {
    netpulse_native::SystemInfo {
        hostname: "unknown".to_string(),
        os_name: "unknown".to_string(),
        os_version: "unknown".to_string(),
        arch: "unknown".to_string(),
    }
}

/// Collects the local network status.
///
/// Every failure is recorded as an availability note; none of them aborts the
/// collection, because `netpulse status` must still show what is readable.
pub fn gather() -> NetworkStatus {
    let (system, system_availability) = match netpulse_native::system_info() {
        Ok(info) => (info, Availability::Available),
        Err(error) => (
            unknown_system_info(),
            Availability::Unavailable(error.to_string()),
        ),
    };

    let (snapshot, interfaces_availability) = match interfaces::snapshot() {
        Ok(snapshot) => (snapshot, Availability::Available),
        Err(error) => (
            interfaces::InterfaceSnapshot {
                interfaces: Vec::new(),
                total: 0,
            },
            Availability::Unavailable(error.to_string()),
        ),
    };

    let (default_routes, routes_availability) = match netpulse_native::routes() {
        Ok(routes) => {
            let defaults: Vec<Route> = routes
                .into_iter()
                .filter(|route| route.is_default())
                .collect();
            (defaults, Availability::Available)
        }
        Err(error) if error.is_unavailable() => {
            (Vec::new(), Availability::Unavailable(error.to_string()))
        }
        Err(error) => (Vec::new(), Availability::Unavailable(error.to_string())),
    };

    let (dns_servers, dns_availability) = match netpulse_native::dns_servers() {
        Ok(servers) => (servers, Availability::Available),
        Err(error) => (Vec::new(), Availability::Unavailable(error.to_string())),
    };

    NetworkStatus {
        system,
        snapshot,
        interfaces_availability,
        default_routes,
        routes_availability,
        dns_servers,
        dns_availability,
        collected_at: time::now_rfc3339(),
        system_availability,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpulse_native::{Interface, InterfaceAddress, InterfaceSnapshot, LinkState};

    fn interface(index: u32, loopback: bool, address: Option<&str>, up: bool) -> Interface {
        Interface {
            index,
            name: format!("if{index}"),
            description: None,
            mtu: Some(1500),
            speed_bps: None,
            if_type: 6,
            link_state: if up { LinkState::Up } else { LinkState::Down },
            admin_up: Some(up),
            has_carrier: Some(up),
            is_loopback: loopback,
            mac: None,
            addresses: address
                .map(|text| {
                    vec![InterfaceAddress {
                        address: text.parse().unwrap(),
                        prefix_len: Some(24),
                        scope_id: 0,
                    }]
                })
                .unwrap_or_default(),
            address_total: 0,
        }
    }

    fn status_of(
        interfaces: Vec<Interface>,
        routes: Vec<Route>,
        dns: Vec<IpAddr>,
    ) -> NetworkStatus {
        NetworkStatus {
            system: unknown_system_info(),
            snapshot: InterfaceSnapshot {
                total: interfaces.len(),
                interfaces,
            },
            interfaces_availability: Availability::Available,
            default_routes: routes,
            routes_availability: Availability::Available,
            dns_servers: dns,
            dns_availability: Availability::Available,
            collected_at: time::now_rfc3339(),
            system_availability: Availability::Available,
        }
    }

    #[test]
    fn availability_reports_reasons() {
        assert!(Availability::Available.is_available());
        assert!(Availability::Available.reason().is_none());
        assert_eq!(Availability::Unavailable("x".into()).reason(), Some("x"));
        assert_eq!(
            Availability::Unavailable("x".into()).as_str(),
            "unavailable"
        );
    }

    #[test]
    fn gateways_skip_unspecified_addresses() {
        let status = status_of(
            vec![],
            vec![
                Route {
                    metric: 0,
                    interface_index: 1,
                    interface_name: None,
                    prefix_len: 0,
                    destination: "0.0.0.0".parse().unwrap(),
                    gateway: "0.0.0.0".parse().unwrap(),
                },
                Route {
                    metric: 10,
                    interface_index: 2,
                    interface_name: None,
                    prefix_len: 0,
                    destination: "0.0.0.0".parse().unwrap(),
                    gateway: "192.168.1.1".parse().unwrap(),
                },
            ],
            vec![],
        );
        assert_eq!(
            status.gateways(),
            vec!["192.168.1.1".parse::<IpAddr>().unwrap()]
        );
        assert!(status.has_default_gateway());
    }

    #[test]
    fn local_ipv4_needs_an_up_interface() {
        let up = status_of(
            vec![interface(1, false, Some("192.168.1.5"), true)],
            vec![],
            vec![],
        );
        assert!(up.has_local_ipv4());
        let down = status_of(
            vec![interface(1, false, Some("192.168.1.5"), false)],
            vec![],
            vec![],
        );
        assert!(!down.has_local_ipv4());
        let loopback = status_of(
            vec![interface(1, true, Some("127.0.0.1"), true)],
            vec![],
            vec![],
        );
        assert!(!loopback.has_local_ipv4());
    }

    #[test]
    fn warnings_cover_every_unavailable_piece() {
        let mut status = status_of(vec![], vec![], vec![]);
        status.routes_availability = Availability::Unavailable("no route table".into());
        status.dns_availability = Availability::Unavailable("no resolv.conf".into());
        let warnings = status.warnings();
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("route table"));
        assert!(warnings[1].contains("DNS"));
    }

    #[test]
    fn gather_never_fails() {
        let status = gather();
        assert!(!status.collected_at.is_empty());
        assert!(!status.system.hostname.is_empty());
    }
}
