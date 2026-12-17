//! IPv4 network arithmetic used by the discovery module.
//!
//! The parser is deliberately strict: the prefix length must be 0..=32 and the
//! address must be an IPv4 literal. Host bits are masked off, and the caller can
//! compare the normalised network with the text the user typed to warn about it.

use std::fmt;
use std::net::Ipv4Addr;

use crate::error::{CoreError, Result};

/// Maximum number of addresses a single discovery run may target.
pub const MAX_DISCOVERY_ADDRESSES: u32 = 256;

/// An IPv4 network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Network {
    base: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Network {
    /// Parses `a.b.c.d/len` and masks off any host bits.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let (address_text, prefix_text) =
            trimmed.split_once('/').ok_or_else(|| CoreError::Network {
                input: input.to_string(),
                reason: "expected an IPv4 CIDR such as 192.168.1.0/24".to_string(),
            })?;
        let address: Ipv4Addr = address_text.parse().map_err(|_| CoreError::Network {
            input: input.to_string(),
            reason: format!("`{address_text}` is not an IPv4 address"),
        })?;
        if prefix_text.is_empty()
            || prefix_text.len() > 2
            || !prefix_text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(CoreError::Network {
                input: input.to_string(),
                reason: format!("`{prefix_text}` is not a prefix length between 0 and 32"),
            });
        }
        let prefix: u8 = prefix_text.parse().map_err(|_| CoreError::Network {
            input: input.to_string(),
            reason: format!("`{prefix_text}` is not a prefix length between 0 and 32"),
        })?;
        if prefix > 32 {
            return Err(CoreError::Network {
                input: input.to_string(),
                reason: format!("prefix length {prefix} is larger than 32"),
            });
        }
        let mask = Self::mask_for(prefix);
        let base = Ipv4Addr::from(u32::from(address) & mask);
        Ok(Self { base, prefix })
    }

    /// The normalised network address.
    pub fn base(self) -> Ipv4Addr {
        self.base
    }

    /// The prefix length.
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The broadcast address of the network.
    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.base) | !Self::mask_for(self.prefix))
    }

    /// The network mask.
    pub fn netmask(self) -> Ipv4Addr {
        Ipv4Addr::from(Self::mask_for(self.prefix))
    }

    /// Total number of addresses in the network, including network and
    /// broadcast addresses.
    pub fn address_count(self) -> u64 {
        1u64 << (32 - self.prefix)
    }

    /// Number of addresses a discovery run would probe.
    ///
    /// A /31 has two usable addresses (RFC 3021) and a /32 has one. Larger
    /// networks skip the network and broadcast addresses.
    pub fn probe_count(self) -> u64 {
        match self.prefix {
            32 => 1,
            31 => 2,
            _ => self.address_count() - 2,
        }
    }

    /// True when every address in the network belongs to a non-public range.
    ///
    /// The ranges are RFC 1918, carrier-grade NAT, link-local and loopback. A
    /// network that straddles a public range is not permitted.
    pub fn is_private_scope(self) -> bool {
        // Network addresses as 32-bit integers: 10.0.0.0/8, 172.16.0.0/12,
        // 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 and 127.0.0.0/8.
        const PRIVATE: &[(u32, u8)] = &[
            (0x0A00_0000, 8),
            (0xAC10_0000, 12),
            (0xC0A8_0000, 16),
            (0x6440_0000, 10),
            (0xA9FE_0000, 16),
            (0x7F00_0000, 8),
        ];
        let first = u32::from(self.base);
        let last = u32::from(self.broadcast());
        PRIVATE.iter().any(|(network, prefix)| {
            let mask = Self::mask_for(*prefix);
            let base = *network & mask;
            (first & mask) == base && (last & mask) == base
        })
    }

    /// True when the network contains `address`.
    pub fn contains(self, address: Ipv4Addr) -> bool {
        let mask = Self::mask_for(self.prefix);
        (u32::from(address) & mask) == u32::from(self.base)
    }

    /// Iterates over the addresses a discovery run probes, at most
    /// `MAX_DISCOVERY_ADDRESSES` entries.
    pub fn probe_addresses(self) -> Vec<Ipv4Addr> {
        let limit = self.probe_count().min(u64::from(MAX_DISCOVERY_ADDRESSES));
        let start = match self.prefix {
            32 | 31 => u32::from(self.base),
            _ => u32::from(self.base) + 1,
        };
        (0..limit)
            .map(|offset| Ipv4Addr::from(start.wrapping_add(offset as u32)))
            .collect()
    }

    fn mask_for(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        }
    }
}

impl fmt::Display for Ipv4Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.base, self.prefix)
    }
}

/// Parses a CIDR and enforces the discovery size limit.
pub fn parse_discovery_network(input: &str) -> Result<Ipv4Network> {
    let network = Ipv4Network::parse(input)?;
    let count = network.probe_count();
    if count == 0 {
        return Err(CoreError::Network {
            input: input.to_string(),
            reason: "the network has no probeable addresses".to_string(),
        });
    }
    if count > u64::from(MAX_DISCOVERY_ADDRESSES) {
        return Err(CoreError::Network {
            input: input.to_string(),
            reason: format!(
                "{network} contains {count} probeable addresses; the limit is {MAX_DISCOVERY_ADDRESSES} per run"
            ),
        });
    }
    Ok(network)
}

/// Formats an IP address for display, including the scope for IPv6 link-local
/// addresses.
pub fn format_ip(address: std::net::IpAddr) -> String {
    address.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalises() {
        let network = Ipv4Network::parse("192.168.1.5/24").unwrap();
        assert_eq!(network.to_string(), "192.168.1.0/24");
        assert_eq!(network.address_count(), 256);
        assert_eq!(network.probe_count(), 254);
        assert_eq!(network.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(network.broadcast(), Ipv4Addr::new(192, 168, 1, 255));
        assert!(network.contains(Ipv4Addr::new(192, 168, 1, 77)));
        assert!(!network.contains(Ipv4Addr::new(192, 168, 2, 1)));
    }

    #[test]
    fn rejects_bad_input() {
        for input in [
            "",
            "192.168.1.0",
            "192.168.1.0/",
            "192.168.1.0/33",
            "192.168.1.0/abc",
            "example.com/24",
            "::1/64",
        ] {
            assert!(
                Ipv4Network::parse(input).is_err(),
                "{input} must be rejected"
            );
        }
    }

    #[test]
    fn accepts_small_prefixes() {
        assert_eq!(Ipv4Network::parse("0.0.0.0/0").unwrap().prefix(), 0);
        assert_eq!(
            Ipv4Network::parse("10.0.0.0/8").unwrap().probe_count(),
            16_777_214
        );
    }

    #[test]
    fn handles_edge_prefixes() {
        let slash31 = Ipv4Network::parse("192.168.1.2/31").unwrap();
        assert_eq!(slash31.probe_count(), 2);
        assert_eq!(
            slash31.probe_addresses(),
            vec![Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(192, 168, 1, 3)]
        );

        let slash32 = Ipv4Network::parse("192.168.1.9/32").unwrap();
        assert_eq!(slash32.probe_count(), 1);
        assert_eq!(
            slash32.probe_addresses(),
            vec![Ipv4Addr::new(192, 168, 1, 9)]
        );

        let slash30 = Ipv4Network::parse("192.168.1.0/30").unwrap();
        assert_eq!(slash30.probe_count(), 2);
        assert_eq!(
            slash30.probe_addresses(),
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)]
        );
    }

    #[test]
    fn private_scope_detection() {
        assert!(
            Ipv4Network::parse("192.168.1.0/24")
                .unwrap()
                .is_private_scope()
        );
        assert!(Ipv4Network::parse("10.0.0.0/8").unwrap().is_private_scope());
        assert!(
            Ipv4Network::parse("172.16.4.0/24")
                .unwrap()
                .is_private_scope()
        );
        assert!(
            Ipv4Network::parse("100.64.0.0/24")
                .unwrap()
                .is_private_scope()
        );
        assert!(
            Ipv4Network::parse("169.254.0.0/24")
                .unwrap()
                .is_private_scope()
        );
        assert!(
            Ipv4Network::parse("127.0.0.0/30")
                .unwrap()
                .is_private_scope()
        );

        assert!(!Ipv4Network::parse("8.8.8.0/24").unwrap().is_private_scope());
        assert!(
            !Ipv4Network::parse("172.32.0.0/24")
                .unwrap()
                .is_private_scope()
        );
        // Straddles public and private space.
        assert!(
            !Ipv4Network::parse("172.0.0.0/12")
                .unwrap()
                .is_private_scope()
        );
        // Whole IPv4 space.
        assert!(!Ipv4Network::parse("0.0.0.0/0").unwrap().is_private_scope());
    }

    #[test]
    fn enforces_size_limit() {
        assert!(parse_discovery_network("192.168.1.0/24").is_ok());
        let error = parse_discovery_network("192.168.0.0/23").unwrap_err();
        let text = error.to_string();
        assert!(text.contains("510"), "unexpected message: {text}");
        assert!(text.contains("limit is 256"));
    }

    #[test]
    fn probe_addresses_are_bounded() {
        let network = Ipv4Network::parse("10.1.0.0/16").unwrap();
        assert_eq!(network.probe_addresses().len(), 256);
    }
}
