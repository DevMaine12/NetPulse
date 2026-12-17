//! `netpulse tcp-check`: a TCP handshake test with no application data.

use std::time::Duration;

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::connectivity::tcp::{self, TcpCheckConfig};
use netpulse_core::error::CoreError;
use netpulse_core::report::millis;

use crate::commands::Context;
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    target: &str,
    port: u16,
    timeout_override: Option<Duration>,
    prefer_ipv6: bool,
) -> Result<u8> {
    if port == 0 {
        return Err(CoreError::Other(
            "the destination port must be between 1 and 65535".to_string(),
        ));
    }
    let config = TcpCheckConfig {
        port,
        timeout: timeout_override.unwrap_or_else(|| context.connect_timeout()),
    };
    let outcome = tcp::tcp_check(target, &config, prefer_ipv6)?;
    let theme = &context.theme;

    if context.json() {
        context.emit_json(
            "tcp-check",
            json!({
                "target": outcome.target,
                "address": outcome.address.to_string(),
                "port": outcome.port,
                "connected": outcome.connected,
                "duration_ms": millis(Some(outcome.duration)),
                "local_address": outcome.local_address.map(|address| address.to_string()),
                "error": outcome.error,
                "attempts": outcome.attempts.iter().map(|attempt| json!({
                    "address": attempt.address.to_string(),
                    "duration_ms": millis(Some(attempt.duration)),
                    "connected": attempt.connected,
                    "error": attempt.error,
                })).collect::<Vec<_>>(),
                "notes": [
                    "Only a TCP handshake was performed; no application data was sent.",
                    "A refused connection proves that the address answered and the port is closed.",
                    "A timeout does not prove that a host is offline: a firewall can filter the port."
                ],
            }),
        );
        return Ok(if outcome.connected { 0 } else { 1 });
    }

    context.header();
    println!(
        "{}",
        theme.heading(format!("tcp-check {}:{}", outcome.target, outcome.port))
    );
    print_row("address", &outcome.address.to_string());
    print_row("port", &outcome.port.to_string());
    if outcome.connected {
        print_row(
            "result",
            &theme.paint(
                Tone::Green,
                format!("connected in {}", context.ms(outcome.duration)),
            ),
        );
        if let Some(local) = outcome.local_address {
            print_row("local address", &local.to_string());
        }
    } else {
        print_row("result", &theme.paint(Tone::Red, "no connection"));
        print_row(
            "reason",
            outcome
                .error
                .as_deref()
                .unwrap_or("the operating system gave no detail"),
        );
    }
    print_row("attempts", &outcome.attempts.len().to_string());

    if outcome.attempts.len() > 1 {
        println!("{}", theme.heading("attempts"));
        let rows: Vec<Vec<String>> = outcome
            .attempts
            .iter()
            .map(|attempt| {
                vec![
                    attempt.address.to_string(),
                    format!("{:.1} ms", attempt.duration.as_secs_f64() * 1_000.0),
                    if attempt.connected {
                        theme.paint(Tone::Green, "connected")
                    } else {
                        theme.paint(Tone::Red, "failed")
                    },
                    attempt.error.clone().unwrap_or_else(|| "—".to_string()),
                ]
            })
            .collect();
        println!(
            "{}",
            theme.table(
                &["address", "duration", "result", "detail"],
                &rows,
                &[Align::Left, Align::Right, Align::Left, Align::Left]
            )
        );
    }

    println!();
    println!(
        "{}",
        theme.dim("Only a TCP handshake was performed. No application data was sent.")
    );
    if !outcome.connected {
        println!();
        println!(
            "{}",
            theme.paint(
                Tone::Yellow,
                "! A filtered port produces a timeout, which does not show whether the host is up."
            )
        );
    }

    Ok(if outcome.connected { 0 } else { 1 })
}

fn print_row(label: &str, value: &str) {
    println!("{:16}{value}", format!("{label} "));
}
