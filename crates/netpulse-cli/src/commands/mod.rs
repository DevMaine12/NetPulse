//! Command implementations and the shared rendering context.

pub mod config_cmd;
pub mod diagnostics;
pub mod dns;
pub mod interfaces;
pub mod ping;
pub mod report;
pub mod route;
pub mod scan;
pub mod status;
pub mod tcp;
pub mod tui;

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use serde_json::json;

use netpulse_core::config::{Config, OutputFormat};
use netpulse_core::diagnostics::CheckStatus;
use netpulse_core::report::Envelope;

use crate::theme::{Theme, Tone};

/// Everything a command needs to render its result.
#[derive(Debug, Clone)]
pub struct Context {
    /// Selected output format.
    pub format: OutputFormat,
    /// Terminal renderer.
    pub theme: Theme,
    /// Effective configuration.
    pub config: Config,
    /// Path that was checked for the configuration.
    pub config_path: PathBuf,
    /// True when the configuration file existed.
    pub config_existed: bool,
    /// `--timeout` override for probe timeouts.
    pub timeout: Option<Duration>,
    /// Suppress informational messages.
    pub quiet: bool,
}

impl Context {
    /// True when JSON was selected.
    pub fn json(&self) -> bool {
        self.format == OutputFormat::Json
    }

    /// Timeout for one ICMP probe.
    pub fn probe_timeout(&self) -> Duration {
        self.timeout.unwrap_or_else(|| self.config.probe_timeout())
    }

    /// Timeout for one DNS query.
    pub fn dns_timeout(&self) -> Duration {
        self.timeout.unwrap_or_else(|| self.config.dns_timeout())
    }

    /// Timeout for one TCP connection.
    pub fn connect_timeout(&self) -> Duration {
        self.timeout
            .unwrap_or_else(|| self.config.connect_timeout())
    }

    /// Writes an informational message to standard error.
    ///
    /// Standard output is reserved for the report so that `--format json` stays valid
    /// when a note is printed.
    pub fn note(&self, message: impl fmt::Display) {
        if !self.quiet {
            eprintln!("{}", self.theme.dim(message));
        }
    }

    /// Prints one JSON envelope on standard output.
    pub fn emit_json<T: Serialize>(&self, command: &str, data: T) {
        let envelope = Envelope::new(command, data);
        match serde_json::to_string_pretty(&envelope) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("error: could not serialize the report: {error}");
            }
        }
    }

    /// Short wordmark line for text reports.
    pub fn header(&self) {
        println!("{}", crate::theme::wordmark(&self.theme));
    }

    /// Formats a duration in milliseconds with three decimals.
    pub fn ms(&self, value: Duration) -> String {
        format!("{:.3} ms", value.as_secs_f64() * 1_000.0)
    }

    /// Formats an optional duration, or a dash when there was no measurement.
    pub fn ms_opt(&self, value: Option<Duration>) -> String {
        match value {
            Some(value) => self.ms(value),
            None => "—".to_string(),
        }
    }
}

/// Renders a diagnostic status badge.
pub fn badge(theme: &Theme, status: CheckStatus) -> String {
    match status {
        CheckStatus::Pass => theme.paint(Tone::Green, "[ PASS ]"),
        CheckStatus::Warning => theme.paint(Tone::Yellow, "[ WARN ]"),
        CheckStatus::Failed => theme.paint(Tone::Red, "[ FAIL ]"),
        CheckStatus::NotAvailable => theme.paint(Tone::Gray, "[ N/A  ]"),
    }
}

/// Formats an interface address with its prefix length.
pub fn address_with_prefix(address: &netpulse_core::interfaces::InterfaceAddress) -> String {
    match address.prefix_len {
        Some(prefix) => format!("{}/{}", address.address, prefix),
        None => address.address.to_string(),
    }
}

/// Formats a byte rate as a short human readable speed.
pub fn speed_text(speed_bps: Option<u64>) -> String {
    match speed_bps {
        None | Some(0) => "—".to_string(),
        Some(speed) if speed >= 1_000_000_000 => format!("{} Gbit/s", speed / 1_000_000_000),
        Some(speed) if speed >= 1_000_000 => format!("{} Mbit/s", speed / 1_000_000),
        Some(speed) => format!("{} kbit/s", speed / 1_000),
    }
}

/// Serializes an interface for JSON output.
pub fn interface_json(interface: &netpulse_core::interfaces::Interface) -> serde_json::Value {
    json!({
        "index": interface.index,
        "name": interface.name,
        "description": interface.description,
        "display_name": interface.display_name(),
        "type": netpulse_core::interfaces::interface_type_name(interface.if_type),
        "if_type": interface.if_type,
        "link_state": interface.link_state.as_str(),
        "admin_up": interface.admin_up,
        "carrier": interface.has_carrier,
        "loopback": interface.is_loopback(),
        "mtu": interface.mtu,
        "speed_bps": interface.speed_bps,
        "mac": interface.mac.map(|mac| mac.to_string()),
        "addresses": interface.addresses.iter().map(|address| json!({
            "address": address.address.to_string(),
            "prefix_len": address.prefix_len,
            "scope_id": address.scope_id,
        })).collect::<Vec<_>>(),
        "address_total": interface.address_total,
    })
}

/// Serializes a route for JSON output.
pub fn route_json(route: &netpulse_core::interfaces::Route) -> serde_json::Value {
    json!({
        "destination": route.destination.to_string(),
        "prefix_len": route.prefix_len,
        "gateway": route.gateway.to_string(),
        "interface_index": route.interface_index,
        "interface_name": route.interface_name,
        "metric": route.metric,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpulse_core::interfaces::{Interface, InterfaceAddress, LinkState, MacAddress};

    fn interface() -> Interface {
        Interface {
            index: 7,
            name: "{XYZ}".to_string(),
            description: Some("Wi-Fi".to_string()),
            mtu: Some(1500),
            speed_bps: Some(866_000_000),
            if_type: 71,
            link_state: LinkState::Up,
            admin_up: Some(true),
            has_carrier: Some(true),
            is_loopback: false,
            mac: Some(MacAddress::new([2, 1, 2, 3, 4, 5])),
            addresses: vec![InterfaceAddress {
                address: "192.168.4.36".parse().unwrap(),
                prefix_len: Some(24),
                scope_id: 0,
            }],
            address_total: 1,
        }
    }

    #[test]
    fn interface_json_contains_only_measured_fields() {
        let value = interface_json(&interface());
        assert_eq!(value["display_name"], "Wi-Fi");
        assert_eq!(value["link_state"], "up");
        assert_eq!(value["addresses"][0]["prefix_len"], 24);
        assert_eq!(value["speed_bps"], 866_000_000u64);
        assert_eq!(value["loopback"], false);
    }

    #[test]
    fn speed_text_is_compact() {
        assert_eq!(speed_text(Some(1_000_000_000)), "1 Gbit/s");
        assert_eq!(speed_text(Some(866_000_000)), "866 Mbit/s");
        assert_eq!(speed_text(None), "—");
        assert_eq!(speed_text(Some(0)), "—");
    }
}
