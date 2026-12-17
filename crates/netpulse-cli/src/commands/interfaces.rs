//! `netpulse interfaces`: the interface table, or the detail of one interface.

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::interfaces::{self, Interface};

use crate::commands::{Context, address_with_prefix, interface_json, speed_text};
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(context: &Context, selector: Option<&str>, all: bool) -> Result<u8> {
    let snapshot = interfaces::snapshot()?;
    let theme = &context.theme;

    if let Some(selector) = selector {
        let interface = interfaces::select(&snapshot, selector)?;
        if context.json() {
            context.emit_json(
                "interfaces",
                json!({ "interface": interface_json(interface) }),
            );
        } else {
            context.header();
            print_detail(context, interface);
        }
        return Ok(0);
    }

    let visible: Vec<&Interface> = snapshot
        .interfaces
        .iter()
        .filter(|interface| all || interface.is_operational() || !interface.addresses.is_empty())
        .collect();

    if context.json() {
        context.emit_json(
            "interfaces",
            json!({
                "total": snapshot.total,
                "returned": visible.len(),
                "truncated": snapshot.is_truncated(),
                "filtered": !all,
                "interfaces": visible.iter().map(|interface| interface_json(interface)).collect::<Vec<_>>(),
            }),
        );
        return Ok(0);
    }

    context.header();
    println!("{}", theme.heading("interfaces"));
    if visible.is_empty() {
        println!(
            "  {}",
            theme.paint(
                Tone::Yellow,
                "no interface is up with an address; use --all to show every interface"
            )
        );
    } else {
        let rows: Vec<Vec<String>> = visible
            .iter()
            .map(|interface| {
                let addresses: Vec<String> = interface
                    .addresses
                    .iter()
                    .map(address_with_prefix)
                    .collect();
                let address_text = if addresses.is_empty() {
                    "—".to_string()
                } else {
                    addresses.join(", ")
                };
                vec![
                    interface.index.to_string(),
                    interface.display_name().to_string(),
                    interfaces::interface_type_name(interface.if_type).to_string(),
                    interfaces::link_state_label(interface.link_state).to_string(),
                    address_text,
                    interface
                        .mtu
                        .map(|mtu| mtu.to_string())
                        .unwrap_or_else(|| "—".to_string()),
                    speed_text(interface.speed_bps),
                ]
            })
            .collect();
        println!(
            "{}",
            theme.table(
                &[
                    "#",
                    "interface",
                    "type",
                    "state",
                    "addresses",
                    "mtu",
                    "speed"
                ],
                &rows,
                &[
                    Align::Right,
                    Align::Left,
                    Align::Left,
                    Align::Left,
                    Align::Left,
                    Align::Right,
                    Align::Right
                ]
            )
        );
    }

    if snapshot.is_truncated() {
        println!(
            "{}",
            theme.paint(
                Tone::Yellow,
                format!(
                    "! {} interfaces exist but only {} fit in the native buffer",
                    snapshot.total,
                    snapshot.interfaces.len()
                )
            )
        );
    }
    println!();
    println!(
        "{}",
        theme.dim("Use `netpulse interfaces <index|name>` for addresses and link details.")
    );
    Ok(0)
}

fn print_detail(context: &Context, interface: &Interface) {
    let theme = &context.theme;
    println!("{}", theme.heading(interface.display_name()));
    print_row("Index", &interface.index.to_string());
    print_row("OS name", &interface.name);
    if let Some(description) = &interface.description {
        print_row("Description", description);
    }
    print_row("Type", interfaces::interface_type_name(interface.if_type));
    print_row(
        "Link state",
        interfaces::link_state_label(interface.link_state),
    );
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
    print_row(
        "MTU",
        &interface
            .mtu
            .map(|mtu| format!("{mtu} bytes"))
            .unwrap_or_else(|| "not reported".to_string()),
    );
    print_row("Speed", &speed_text(interface.speed_bps));
    print_row(
        "Loopback",
        if interface.is_loopback() { "yes" } else { "no" },
    );
    if let Some(mac) = interface.mac {
        print_row("MAC", &mac.to_string());
    }

    println!("{}", theme.heading("addresses"));
    if interface.addresses.is_empty() {
        println!("  none reported");
    } else {
        for address in &interface.addresses {
            let mut line = address_with_prefix(address);
            if address.scope_id != 0 {
                line.push_str(&format!("  scope {}", address.scope_id));
            }
            println!("  {line}");
        }
        if interface.addresses_truncated() {
            println!(
                "{}",
                theme.paint(
                    Tone::Yellow,
                    format!(
                        "! {} addresses exist; only {} fit",
                        interface.address_total,
                        interface.addresses.len()
                    )
                )
            );
        }
    }
}

fn print_row(label: &str, value: &str) {
    println!("{:14}{value}", format!("{label} "));
}
