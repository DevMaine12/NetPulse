//! Interface discovery on top of the native layer.
//!
//! All values come from the C++ library, which asks the operating system. This
//! module adds the selection rules the CLI needs; it never invents data.

use std::net::IpAddr;

use crate::error::{CoreError, Result};

pub use netpulse_native::{
    Interface, InterfaceAddress, InterfaceSnapshot, LinkState, MacAddress, Route, SystemInfo,
};

/// Reads the interface table from the operating system.
pub fn snapshot() -> Result<InterfaceSnapshot> {
    netpulse_native::interfaces().map_err(CoreError::from)
}

/// Interfaces that the OS reports as up and that have at least one address.
pub fn operational(snapshot: &InterfaceSnapshot) -> Vec<&Interface> {
    snapshot
        .interfaces
        .iter()
        .filter(|interface| interface.is_operational())
        .collect()
}

/// Interfaces that have at least one IP address, regardless of link state.
pub fn with_addresses(snapshot: &InterfaceSnapshot) -> Vec<&Interface> {
    snapshot
        .interfaces
        .iter()
        .filter(|interface| !interface.addresses.is_empty())
        .collect()
}

/// Finds one interface by index, OS name or description.
///
/// The selector is compared case-insensitively against the name, the
/// description and the display name. A selector that matches more than one
/// interface is rejected instead of guessing.
pub fn select<'a>(snapshot: &'a InterfaceSnapshot, selector: &str) -> Result<&'a Interface> {
    let wanted = selector.trim();
    if wanted.is_empty() {
        return Err(CoreError::Other("interface selector is empty".to_string()));
    }
    if let Ok(index) = wanted.parse::<u32>() {
        if let Some(found) = snapshot
            .interfaces
            .iter()
            .find(|interface| interface.index == index)
        {
            return Ok(found);
        }
    }
    let matches: Vec<&Interface> = snapshot
        .interfaces
        .iter()
        .filter(|interface| {
            interface.name.eq_ignore_ascii_case(wanted)
                || interface
                    .description
                    .as_deref()
                    .is_some_and(|text| text.eq_ignore_ascii_case(wanted))
                || interface.display_name().eq_ignore_ascii_case(wanted)
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => {
            let available: Vec<String> = snapshot
                .interfaces
                .iter()
                .map(|interface| format!("{} ({})", interface.display_name(), interface.index))
                .collect();
            Err(CoreError::Other(format!(
                "no interface matches `{wanted}`. Available interfaces: {}",
                available.join(", ")
            )))
        }
        _ => Err(CoreError::Other(format!(
            "`{wanted}` matches more than one interface; use the interface index"
        ))),
    }
}

/// Chooses the interface that carries the default route, when possible.
///
/// Order of preference:
/// 1. the interface of an IPv4 default route,
/// 2. the interface of any default route,
/// 3. the first operational interface that has an IPv4 address,
/// 4. the first operational interface,
/// 5. the first interface at all.
pub fn primary<'a>(snapshot: &'a InterfaceSnapshot, routes: &[Route]) -> Option<&'a Interface> {
    let by_index = |index: u32| {
        snapshot
            .interfaces
            .iter()
            .find(|interface| interface.index == index)
    };
    for default in routes.iter().filter(|route| route.is_default()) {
        if let Some(found) = by_index(default.interface_index) {
            if matches!(default.destination, IpAddr::V4(_)) {
                return Some(found);
            }
        }
    }
    for default in routes.iter().filter(|route| route.is_default()) {
        if let Some(found) = by_index(default.interface_index) {
            return Some(found);
        }
    }
    snapshot
        .interfaces
        .iter()
        .filter(|interface| interface.is_operational() && !interface.is_loopback())
        .find(|interface| interface.ipv4().next().is_some())
        .or_else(|| {
            snapshot
                .interfaces
                .iter()
                .find(|interface| interface.is_operational() && !interface.is_loopback())
        })
        .or_else(|| {
            snapshot
                .interfaces
                .iter()
                .find(|interface| !interface.is_loopback())
        })
        .or_else(|| snapshot.interfaces.first())
}

/// Human readable interface type, derived from the raw OS value.
///
/// Windows reports IANA ifType values; Linux reports ARPHRD_* values. Both sets
/// are documented by their operating systems, so the mapping is data, not a
/// guess.
pub fn interface_type_name(raw: u32) -> &'static str {
    #[cfg(windows)]
    {
        match raw {
            6 => "ethernet",
            23 => "ppp",
            24 => "loopback",
            71 => "wifi",
            131 => "tunnel",
            243 => "wwan",
            _ => "other",
        }
    }
    #[cfg(not(windows))]
    {
        match raw {
            1 => "ethernet",
            512 => "ppp",
            772 => "loopback",
            776 => "sit-tunnel",
            801 => "wifi",
            768 => "tunnel",
            _ => "other",
        }
    }
}

/// Link state as a short label for tables.
pub fn link_state_label(state: LinkState) -> &'static str {
    match state {
        LinkState::Up => "up",
        LinkState::Down => "down",
        LinkState::Dormant => "dormant",
        LinkState::NotPresent => "not-present",
        LinkState::LowerLayerDown => "lower-layer-down",
        LinkState::Testing => "testing",
        LinkState::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpulse_native::Route;

    fn interface(
        index: u32,
        name: &str,
        description: Option<&str>,
        up: bool,
        address: Option<&str>,
    ) -> Interface {
        Interface {
            index,
            name: name.to_string(),
            description: description.map(str::to_string),
            mtu: Some(1500),
            speed_bps: Some(1_000_000_000),
            if_type: 6,
            link_state: if up { LinkState::Up } else { LinkState::Down },
            admin_up: Some(up),
            has_carrier: Some(up),
            is_loopback: name == "lo",
            mac: Some(MacAddress::new([2, 0, 0, 0, 0, 1])),
            addresses: address
                .map(|text| {
                    vec![InterfaceAddress {
                        address: text.parse().expect("test address"),
                        prefix_len: Some(24),
                        scope_id: 0,
                    }]
                })
                .unwrap_or_default(),
            address_total: 0,
        }
    }

    fn route(index: u32, destination: &str, prefix_len: u8, gateway: &str) -> Route {
        Route {
            metric: 0,
            interface_index: index,
            interface_name: None,
            prefix_len,
            destination: destination.parse().expect("test destination"),
            gateway: gateway.parse().expect("test gateway"),
        }
    }

    fn snapshot_of(interfaces: Vec<Interface>) -> InterfaceSnapshot {
        InterfaceSnapshot {
            total: interfaces.len(),
            interfaces,
        }
    }

    #[test]
    fn selects_by_name_description_and_index() {
        let snapshot = snapshot_of(vec![
            interface(4, "{AAA}", Some("Wi-Fi"), true, Some("192.168.1.20")),
            interface(7, "eth0", None, true, Some("10.0.0.2")),
        ]);
        assert_eq!(select(&snapshot, "eth0").unwrap().index, 7);
        assert_eq!(select(&snapshot, "wi-fi").unwrap().index, 4);
        assert_eq!(select(&snapshot, "4").unwrap().index, 4);
        assert_eq!(select(&snapshot, "{aaa}").unwrap().index, 4);
        assert!(select(&snapshot, "wlan9").is_err());
        assert!(select(&snapshot, "  ").is_err());
    }

    #[test]
    fn rejects_ambiguous_selectors() {
        let snapshot = snapshot_of(vec![
            interface(1, "a", Some("Same"), true, None),
            interface(2, "b", Some("Same"), true, None),
        ]);
        let error = select(&snapshot, "same").unwrap_err().to_string();
        assert!(error.contains("more than one interface"));
    }

    #[test]
    fn primary_prefers_the_default_route() {
        let snapshot = snapshot_of(vec![
            interface(1, "lo", None, true, Some("127.0.0.1")),
            interface(2, "eth0", None, true, Some("192.168.1.2")),
            interface(3, "wlan0", None, true, Some("10.0.0.5")),
        ]);
        let routes = vec![route(3, "0.0.0.0", 0, "10.0.0.1")];
        assert_eq!(primary(&snapshot, &routes).unwrap().index, 3);
    }

    #[test]
    fn primary_falls_back_to_the_first_operational_interface() {
        let snapshot = snapshot_of(vec![
            interface(1, "lo", None, true, Some("127.0.0.1")),
            interface(2, "down0", None, false, Some("192.168.1.2")),
            interface(3, "up0", None, true, Some("192.168.1.3")),
        ]);
        assert_eq!(primary(&snapshot, &[]).unwrap().index, 3);
    }

    #[test]
    fn primary_handles_an_empty_snapshot() {
        let snapshot = snapshot_of(Vec::new());
        assert!(primary(&snapshot, &[]).is_none());
    }

    #[test]
    fn operational_filters_by_state_and_address() {
        let snapshot = snapshot_of(vec![
            interface(1, "a", None, true, Some("192.168.1.2")),
            interface(2, "b", None, false, Some("192.168.1.3")),
            interface(3, "c", None, true, None),
        ]);
        let operational = operational(&snapshot);
        assert_eq!(operational.len(), 1);
        assert_eq!(operational[0].index, 1);
        assert_eq!(with_addresses(&snapshot).len(), 2);
    }

    #[test]
    fn type_names_are_platform_specific() {
        let ethernet_type = if cfg!(windows) { 6 } else { 1 };
        assert_eq!(interface_type_name(ethernet_type), "ethernet");
        assert_eq!(interface_type_name(9999), "other");
    }
}
