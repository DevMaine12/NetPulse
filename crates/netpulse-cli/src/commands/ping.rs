//! `netpulse ping`: ICMP echo measurements.

use std::time::Duration;

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::connectivity::ping::{self, MAX_PROBES, ProbeStatus};
use netpulse_core::report::millis;

use crate::commands::Context;
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    target: &str,
    count: u16,
    interval: Duration,
    ttl: u8,
    timeout_override: Option<Duration>,
    prefer_ipv6: bool,
) -> Result<u8> {
    if count == 0 || count > MAX_PROBES {
        return Err(netpulse_core::CoreError::Other(format!(
            "the probe count must be between 1 and {MAX_PROBES}"
        )));
    }
    if ttl == 0 || ttl > 64 {
        return Err(netpulse_core::CoreError::Other(
            "the time to live must be between 1 and 64".to_string(),
        ));
    }
    let config = ping::PingConfig {
        count,
        timeout: timeout_override.unwrap_or_else(|| context.probe_timeout()),
        interval,
        max_ttl: ttl,
    };
    let outcome = ping::ping(target, &config, prefer_ipv6)?;
    let theme = &context.theme;

    if context.json() {
        context.emit_json(
            "ping",
            json!({
                "target": outcome.target,
                "address": outcome.address.to_string(),
                "addresses": outcome.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "method": {
                    "id": outcome.method.id(),
                    "description": outcome.method.description(),
                },
                "samples": outcome.samples.iter().map(|sample| json!({
                    "sequence": sample.sequence,
                    "status": sample.status.label(),
                    "rtt_ms": millis(sample.rtt),
                    "responder": sample.responder.map(|address| address.to_string()),
                    "detail": sample.status.detail(),
                })).collect::<Vec<_>>(),
                "stats": {
                    "sent": outcome.stats.sent,
                    "received": outcome.stats.received,
                    "loss_percent": outcome.stats.loss_percent(),
                    "min_ms": millis(outcome.stats.min),
                    "average_ms": millis(outcome.stats.average),
                    "max_ms": millis(outcome.stats.max),
                    "stddev_ms": millis(outcome.stats.stddev),
                },
                "responders": outcome.responders().iter().map(ToString::to_string).collect::<Vec<_>>(),
                "mixed_responders": outcome.mixed_responders,
                "notes": [
                    "A missing reply is not proof that a host is offline: ICMP is often filtered or rate limited.",
                    "Round trip times are measured by the operating system, not estimated."
                ],
            }),
        );
        return Ok(if outcome.is_reachable() { 0 } else { 1 });
    }

    context.header();
    println!("{}", theme.heading(format!("ping {}", outcome.target)));
    print_row("address", &outcome.address.to_string());
    if outcome.addresses.len() > 1 {
        let others: Vec<String> = outcome
            .addresses
            .iter()
            .filter(|address| **address != outcome.address)
            .map(ToString::to_string)
            .collect();
        print_row("other addresses", &others.join(", "));
    }
    print_row("method", outcome.method.description());
    println!();

    let rows: Vec<Vec<String>> = outcome
        .samples
        .iter()
        .map(|sample| {
            let (status, tone) = match &sample.status {
                ProbeStatus::Reply => ("reply", Tone::Green),
                ProbeStatus::Timeout => ("no reply", Tone::Yellow),
                ProbeStatus::TtlExpired => ("ttl expired", Tone::Yellow),
                ProbeStatus::Unreachable(_) => ("unreachable", Tone::Red),
                ProbeStatus::Failed(_) => ("failed", Tone::Red),
            };
            let detail = sample
                .status
                .detail()
                .map(|text| format!(" · {text}"))
                .unwrap_or_default();
            vec![
                sample.sequence.to_string(),
                theme.paint(tone, status),
                context.ms_opt(sample.rtt),
                sample
                    .responder
                    .map(|address| address.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                format!("{detail}"),
            ]
        })
        .collect();
    println!(
        "{}",
        theme.table(
            &["#", "result", "rtt", "responder", "detail"],
            &rows,
            &[
                Align::Right,
                Align::Left,
                Align::Right,
                Align::Left,
                Align::Left
            ]
        )
    );

    println!("{}", theme.heading("summary"));
    println!(
        "  sent {}   received {}   loss {:.1}%",
        outcome.stats.sent,
        outcome.stats.received,
        outcome.stats.loss_percent()
    );
    match (
        outcome.stats.min,
        outcome.stats.average,
        outcome.stats.max,
        outcome.stats.stddev,
    ) {
        (Some(min), Some(average), Some(max), Some(stddev)) => println!(
            "  rtt min {:.2} ms   avg {:.2} ms   max {:.2} ms   stddev {:.2} ms",
            min.as_secs_f64() * 1_000.0,
            average.as_secs_f64() * 1_000.0,
            max.as_secs_f64() * 1_000.0,
            stddev.as_secs_f64() * 1_000.0
        ),
        _ => println!("  no round trip time is available because no reply arrived"),
    }

    if outcome.mixed_responders {
        println!();
        println!(
            "{}",
            theme.paint(
                Tone::Yellow,
                "! Replies came from more than one address; latency figures describe the mix, not one host."
            )
        );
    }
    if !outcome.is_reachable() {
        println!();
        println!(
            "{}",
            theme.paint(
                Tone::Yellow,
                "! No reply. This does not prove that the host is offline: firewalls and rate limits cause the same result."
            )
        );
    }

    Ok(if outcome.is_reachable() { 0 } else { 1 })
}

fn print_row(label: &str, value: &str) {
    println!("{:16}{value}", format!("{label} "));
}
