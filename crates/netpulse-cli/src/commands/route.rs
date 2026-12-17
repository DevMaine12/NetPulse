//! `netpulse route`: route path diagnostics with increasing time to live.

use std::time::Duration;

use serde_json::json;

use netpulse_core::connectivity::ping::ProbeStatus;
use netpulse_core::report::millis;
use netpulse_core::route::{self, RouteConfig, RouteHop};
use netpulse_core::{CoreError, Result};

use crate::commands::Context;
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    target: &str,
    max_hops: u8,
    probes: u8,
    timeout_override: Option<Duration>,
    prefer_ipv6: bool,
) -> Result<u8> {
    if max_hops == 0 || max_hops > 64 {
        return Err(CoreError::Other(
            "the hop limit must be between 1 and 64".to_string(),
        ));
    }
    if probes == 0 || probes > 3 {
        return Err(CoreError::Other(
            "the probes per hop must be between 1 and 3".to_string(),
        ));
    }
    let config = RouteConfig {
        max_hops,
        timeout: timeout_override.unwrap_or_else(|| context.probe_timeout()),
        probes_per_hop: probes,
        interval: Duration::from_millis(50),
    };
    let outcome = route::trace(target, &config, prefer_ipv6)?;
    let theme = &context.theme;

    if context.json() {
        context.emit_json(
            "route",
            json!({
                "target": outcome.target,
                "address": outcome.address.to_string(),
                "reached": outcome.reached,
                "stop_reason": outcome.stop_reason.as_str(),
                "stop_explanation": outcome.stop_reason.explanation(),
                "method": {
                    "id": outcome.method.id(),
                    "description": outcome.method.description(),
                },
                "hops": outcome.hops.iter().map(hop_json).collect::<Vec<_>>(),
                "note": "Routers may filter ICMP. A silent hop is not labelled as broken.",
            }),
        );
        return Ok(if outcome.reached { 0 } else { 1 });
    }

    context.header();
    println!("{}", theme.heading(format!("route {}", outcome.target)));
    print_row("address", &outcome.address.to_string());
    print_row("method", outcome.method.description());
    println!();

    let rows: Vec<Vec<String>> = outcome.hops.iter().map(|hop| hop_row(theme, hop)).collect();
    println!(
        "{}",
        theme.table(
            &["hop", "address", "rtt", "state"],
            &rows,
            &[Align::Right, Align::Left, Align::Right, Align::Left]
        )
    );

    println!("{}", theme.heading("result"));
    if outcome.reached {
        println!(
            "  {} destination reached after {} hop(s)",
            theme.paint(Tone::Green, "✓"),
            outcome.hops.len()
        );
    } else {
        println!(
            "  {} destination not reached: {}",
            theme.paint(Tone::Yellow, "!"),
            outcome.stop_reason.explanation()
        );
        println!(
            "  {}",
            theme.wrap(
                "Routers and firewalls may drop ICMP. A silent hop means that no message arrived, not that the node is down.",
                2
            )
        );
    }

    Ok(if outcome.reached { 0 } else { 1 })
}

fn hop_json(hop: &RouteHop) -> serde_json::Value {
    json!({
        "ttl": hop.ttl,
        "answered": hop.answered(),
        "ttl_expired": hop.ttl_expired(),
        "reached_destination": hop.reached_destination(),
        "responders": hop.responders().iter().map(ToString::to_string).collect::<Vec<_>>(),
        "best_rtt_ms": millis(hop.best_rtt()),
        "probes": hop.probes.iter().map(|probe| json!({
            "status": probe.status.label(),
            "rtt_ms": millis(probe.rtt),
            "responder": probe.responder.map(|address| address.to_string()),
        })).collect::<Vec<_>>(),
    })
}

fn hop_row(theme: &crate::theme::Theme, hop: &RouteHop) -> Vec<String> {
    let responders = hop.responders();
    let address = if responders.is_empty() {
        "—".to_string()
    } else {
        responders
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let state = if hop.reached_destination() {
        theme.paint(Tone::Green, "destination")
    } else if hop.answered() {
        theme.paint(Tone::Plain, "ttl expired")
    } else {
        theme.paint(Tone::Yellow, "no answer")
    };
    let mut rtt = Vec::new();
    for probe in &hop.probes {
        let label = match &probe.status {
            ProbeStatus::Reply => "reply",
            ProbeStatus::Timeout => "no reply",
            ProbeStatus::TtlExpired => "ttl",
            ProbeStatus::Unreachable(_) => "unreachable",
            ProbeStatus::Failed(_) => "failed",
        };
        rtt.push(match probe.rtt {
            Some(duration) => format!("{label} {:.1} ms", duration.as_secs_f64() * 1_000.0),
            None => label.to_string(),
        });
    }
    vec![hop.ttl.to_string(), address, rtt.join(" · "), state]
}

fn print_row(label: &str, value: &str) {
    println!("{:12}{value}", format!("{label} "));
}
