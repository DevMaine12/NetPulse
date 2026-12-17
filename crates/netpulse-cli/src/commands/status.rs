//! `netpulse status`: a snapshot of the local network configuration.

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::status::{self, Availability};

use crate::commands::{Context, address_with_prefix, interface_json, route_json, speed_text};
use crate::theme::Tone;

fn availability_json(value: &Availability) -> serde_json::Value {
    json!({ "state": value.as_str(), "reason": value.reason() })
}

/// Runs the command and returns its exit code.
pub fn run(context: &Context) -> Result<u8> {
    let status = status::gather();
    let theme = &context.theme;

    if context.json() {
        let interfaces: Vec<serde_json::Value> = status
            .snapshot
            .interfaces
            .iter()
            .map(interface_json)
            .collect();
        context.emit_json(
            "status",
            json!({
                "collected_at": status.collected_at,
                "system": {
                    "hostname": status.system.hostname,
                    "os": status.system.os_name,
                    "os_version": status.system.os_version,
                    "arch": status.system.arch,
                    "availability": availability_json(&status.system_availability),
                },
                "interfaces": interfaces,
                "interface_total": status.snapshot.total,
                "interfaces_truncated": status.snapshot.is_truncated(),
                "interfaces_availability": availability_json(&status.interfaces_availability),
                "default_routes": status.default_routes.iter().map(route_json).collect::<Vec<_>>(),
                "routes_availability": availability_json(&status.routes_availability),
                "dns_servers": status.dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "dns_availability": availability_json(&status.dns_availability),
                "warnings": status.warnings(),
            }),
        );
        return Ok(0);
    }

    context.header();
    println!("{}", theme.heading("system"));
    print_row("Host", &status.system.hostname);
    print_row("OS", &status.system.os_name);
    print_row("Version", &status.system.os_version);
    print_row("Architecture", &status.system.arch);
    print_row("Collected", &status.collected_at);

    println!("{}", theme.heading("primary link"));
    match status.primary_interface() {
        Some(interface) => {
            print_row(
                "Interface",
                &format!("{} (index {})", interface.display_name(), interface.index),
            );
            let addresses: Vec<String> = interface
                .addresses
                .iter()
                .map(address_with_prefix)
                .collect();
            if addresses.is_empty() {
                print_row("Addresses", "none reported");
            } else {
                for (index, address) in addresses.iter().enumerate() {
                    print_row(if index == 0 { "Addresses" } else { "" }, address);
                }
            }
            print_row("Link state", interface.link_state.as_str());
            print_row(
                "Admin state",
                match interface.admin_up {
                    Some(true) => "enabled",
                    Some(false) => "disabled",
                    None => "not reported",
                },
            );
            print_row(
                "Carrier",
                match interface.has_carrier {
                    Some(true) => "detected",
                    Some(false) => "not detected",
                    None => "not reported",
                },
            );
            print_row("Speed", &speed_text(interface.speed_bps));
            print_row(
                "MTU",
                &interface
                    .mtu
                    .map(|mtu| format!("{mtu} bytes"))
                    .unwrap_or_else(|| "not reported".to_string()),
            );
            if let Some(mac) = interface.mac {
                print_row("MAC", &mac.to_string());
            }
        }
        None => println!(
            "  {}",
            theme.paint(Tone::Yellow, "no interface is available")
        ),
    }

    println!("{}", theme.heading("default gateway"));
    if status.default_routes.is_empty() {
        println!(
            "  {}",
            theme.paint(Tone::Yellow, "no default route is configured or readable")
        );
    } else {
        for route in &status.default_routes {
            let via = route
                .interface_name
                .clone()
                .or_else(|| {
                    status
                        .snapshot
                        .interfaces
                        .iter()
                        .find(|interface| interface.index == route.interface_index)
                        .map(|interface| interface.display_name().to_string())
                })
                .unwrap_or_else(|| format!("interface {}", route.interface_index));
            println!(
                "  {} via {} (metric {})",
                theme.paint(Tone::Cyan, route.gateway),
                via,
                route.metric
            );
        }
    }

    println!("{}", theme.heading("dns resolvers"));
    if status.dns_servers.is_empty() {
        println!(
            "  {}",
            theme.paint(Tone::Yellow, "no resolver is configured or readable")
        );
    } else {
        for server in &status.dns_servers {
            println!("  {server}");
        }
    }

    println!("{}", theme.heading("interfaces"));
    let operational = status.operational_interfaces().len();
    println!(
        "  {} reported, {} up with at least one address",
        status.snapshot.interfaces.len(),
        operational
    );
    println!(
        "  {}",
        theme.dim("Run `netpulse interfaces` for the full table.")
    );

    let warnings = status.warnings();
    if !warnings.is_empty() {
        println!("{}", theme.heading("warnings"));
        for warning in warnings {
            println!(
                "  {} {}",
                theme.paint(Tone::Yellow, "!"),
                theme.wrap(&warning, 4)
            );
        }
    }

    let nothing_readable = !status.system_availability.is_available()
        && !status.interfaces_availability.is_available()
        && !status.routes_availability.is_available()
        && !status.dns_availability.is_available();
    Ok(if nothing_readable { 3 } else { 0 })
}

fn print_row(label: &str, value: &str) {
    if label.is_empty() {
        println!("{:14}{value}", "");
    } else {
        println!("{:14}{value}", format!("{label} "));
    }
}
