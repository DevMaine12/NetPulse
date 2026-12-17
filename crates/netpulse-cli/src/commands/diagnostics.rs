//! `netpulse diagnostics`: the combined check engine with explicit verdicts.

use std::net::IpAddr;

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::diagnostics::{self, CheckStatus, DiagnosticOptions, DiagnosticReport};
use netpulse_core::dns::Resolver;
use netpulse_core::error::CoreError;

use crate::commands::{Context, badge};
use crate::theme::Tone;

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    target: Option<&str>,
    port: Option<u16>,
    skip_remote: bool,
    servers: &[IpAddr],
) -> Result<u8> {
    let target = target
        .map(str::to_string)
        .unwrap_or_else(|| context.config.diagnostics.target.clone());
    if target.trim().is_empty() {
        return Err(CoreError::Other(
            "the diagnostics target is empty".to_string(),
        ));
    }
    let port = port.unwrap_or(context.config.diagnostics.tcp_port);
    if port == 0 {
        return Err(CoreError::Other(
            "the TCP port must be between 1 and 65535".to_string(),
        ));
    }

    let resolver = if servers.is_empty() {
        None
    } else {
        Some(Resolver::with_port(
            servers.to_vec(),
            53,
            context.dns_timeout(),
            1,
        ))
    };

    let mut options = DiagnosticOptions::new(target);
    options.probe_count = context.config.ping.count.min(4);
    options.probe_timeout = context.probe_timeout();
    options.dns_timeout = context.dns_timeout();
    options.connect_timeout = context.connect_timeout();
    options.port = port;
    options.skip_remote = skip_remote || context.config.diagnostics.skip_remote;
    options.resolver = resolver;

    let report = diagnostics::run(&options);
    render(context, &report);
    Ok(match report.overall {
        CheckStatus::Failed => 1,
        CheckStatus::NotAvailable => 3,
        _ => 0,
    })
}

fn render(context: &Context, report: &DiagnosticReport) {
    let theme = &context.theme;
    if context.json() {
        context.emit_json(
            "diagnostics",
            json!({
                "target": report.target,
                "generated_at": report.generated_at,
                "overall": report.overall.as_str(),
                "summary": report.summary(),
                "counts": {
                    "pass": report.count(CheckStatus::Pass),
                    "warning": report.count(CheckStatus::Warning),
                    "failed": report.count(CheckStatus::Failed),
                    "not_available": report.count(CheckStatus::NotAvailable),
                },
                "checks": report.checks.iter().map(|check| json!({
                    "id": check.id,
                    "name": check.name,
                    "status": check.status.as_str(),
                    "summary": check.summary,
                    "details": check.details.iter().map(|(key, value)| json!({
                        "key": key,
                        "value": value,
                    })).collect::<Vec<_>>(),
                    "suggestion": check.suggestion,
                })).collect::<Vec<_>>(),
                "notes": report.notes,
            }),
        );
        return;
    }

    context.header();
    println!(
        "{}",
        theme.heading(format!("diagnostics · {}", report.target))
    );
    for check in &report.checks {
        println!();
        println!(
            "  {} {}",
            badge(theme, check.status),
            theme.bold(&check.name)
        );
        println!("  {}", theme.wrap(&check.summary, 2));
        let width = check
            .details
            .iter()
            .map(|(key, _)| key.len())
            .max()
            .unwrap_or(0)
            .min(24);
        for (key, value) in &check.details {
            println!("    {:width$}  {}", key, value, width = width);
        }
        if let Some(suggestion) = &check.suggestion {
            println!(
                "    {} {}",
                theme.paint(Tone::Cyan, "→"),
                theme.wrap(suggestion, 4)
            );
        }
    }

    println!("{}", theme.heading("overall"));
    let (tone, label) = match report.overall {
        CheckStatus::Pass => (Tone::Green, "PASS"),
        CheckStatus::Warning => (Tone::Yellow, "WARNING"),
        CheckStatus::Failed => (Tone::Red, "FAILED"),
        CheckStatus::NotAvailable => (Tone::Gray, "NOT AVAILABLE"),
    };
    println!("  {} {}", theme.paint(tone, label), report.summary());
    println!();
    for note in &report.notes {
        println!("  {}", theme.dim(note));
    }
}
