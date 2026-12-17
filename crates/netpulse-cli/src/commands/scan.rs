//! `netpulse scan`: authorised discovery of one private IPv4 network.
//!
//! The command never starts a probe before the scope and the authorisation flag
//! pass validation. It prints the scope first, so the operator can see exactly
//! what would be touched even when the request is refused by a later rule.

use std::time::Duration;

use serde_json::json;

use netpulse_core::discovery::{self, DiscoveryOutcome, DiscoveryRequest};
use netpulse_core::net;
use netpulse_core::report::millis;
use netpulse_core::{CoreError, Result};

use crate::commands::Context;
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    network_text: &str,
    authorized: bool,
    port: Option<u16>,
    concurrency: usize,
    timeout: Duration,
    identify: bool,
) -> Result<u8> {
    let network = net::parse_discovery_network(network_text)?;
    if !authorized {
        return Err(CoreError::DiscoveryRefused(format!(
            "discovery of {network} needs explicit authorisation. You must own the network or have written \
             permission to assess it. Re-run with `--yes` after you confirm that."
        )));
    }
    if let Some(port) = port {
        if port == 0 {
            return Err(CoreError::Other(
                "the probe port must be between 1 and 65535".to_string(),
            ));
        }
    }

    let mut request = DiscoveryRequest::new(network);
    request.timeout = timeout;
    request.concurrency = concurrency;
    request.port = port;
    request.identify = identify;
    request.authorized = true;
    request.validate()?;

    let theme = &context.theme;
    if !context.json() {
        context.header();
        println!("{}", theme.heading("authorised discovery"));
        print_row("network", &network.to_string());
        print_row("probes", &format!("{} addresses", network.probe_count()));
        print_row("concurrency", &format!("{concurrency} workers"));
        print_row(
            "timeout",
            &format!("{:.0} ms per probe", timeout.as_secs_f64() * 1_000.0),
        );
        if let Some(port) = port {
            print_row("tcp port", &port.to_string());
        }
    }

    let outcome = discovery::scan(&request)?;

    if context.json() {
        context.emit_json(
            "scan",
            json!({
                "network": outcome.network,
                "address_count": outcome.address_count,
                "probed": outcome.probed,
                "concurrency": outcome.concurrency,
                "duration_ms": millis(Some(outcome.duration)),
                "tcp_port": port,
                "hosts": outcome.responders.iter().map(|host| json!({
                    "address": host.address.to_string(),
                    "rtt_ms": millis(host.rtt),
                    "tcp_state": host.tcp.map(discovery::TcpProbeResult::label),
                    "hostname": host.hostname,
                })).collect::<Vec<_>>(),
                "warnings": outcome.warnings,
                "limitation": DiscoveryOutcome::limitation_note(),
            }),
        );
        return Ok(0);
    }

    println!("{}", theme.heading("responsive hosts"));
    if outcome.responders.is_empty() {
        println!(
            "  {}",
            theme.paint(Tone::Yellow, "no host answered an echo request")
        );
    } else {
        let rows: Vec<Vec<String>> = outcome
            .responders
            .iter()
            .map(|host| {
                vec![
                    host.address.to_string(),
                    context.ms_opt(host.rtt),
                    match host.tcp {
                        Some(discovery::TcpProbeResult::Open) => theme.paint(Tone::Green, "open"),
                        Some(discovery::TcpProbeResult::Closed) => theme.paint(Tone::Red, "closed"),
                        Some(discovery::TcpProbeResult::Unknown) => {
                            theme.paint(Tone::Yellow, "no answer")
                        }
                        None => "—".to_string(),
                    },
                    host.hostname.clone().unwrap_or_else(|| "—".to_string()),
                ]
            })
            .collect();
        println!(
            "{}",
            theme.table(
                &["address", "rtt", "tcp", "name"],
                &rows,
                &[Align::Left, Align::Right, Align::Left, Align::Left]
            )
        );
    }

    println!("{}", theme.heading("summary"));
    println!(
        "  probed {} of {} addresses",
        outcome.probed, outcome.address_count
    );
    println!(
        "  {} host(s) answered in {:.0} ms",
        outcome.responders.len(),
        outcome.duration.as_secs_f64() * 1_000.0
    );
    for warning in &outcome.warnings {
        println!("  {} {}", theme.paint(Tone::Yellow, "!"), warning);
    }
    println!();
    println!("{}", theme.wrap(DiscoveryOutcome::limitation_note(), 2));

    Ok(0)
}

fn print_row(label: &str, value: &str) {
    println!("{:14}{value}", format!("{label} "));
}
