//! `netpulse report`: one document that combines configuration, interfaces,
//! routes, resolvers and diagnostics.
//!
//! The report is assembled from the same measurements as the individual
//! commands. It never adds a conclusion that the checks did not produce.

use std::fs;
use std::path::Path;

use serde_json::json;

use netpulse_core::diagnostics::{self, CheckStatus, DiagnosticOptions, DiagnosticReport};
use netpulse_core::interfaces::Route;
use netpulse_core::report::Envelope;
use netpulse_core::status::{self, NetworkStatus};
use netpulse_core::{CoreError, Result};

use crate::commands::{
    Context, address_with_prefix, badge, interface_json, route_json, speed_text,
};
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    output: Option<&Path>,
    target: Option<&str>,
    skip_remote: bool,
) -> Result<u8> {
    let status = status::gather();
    let (routes, routes_error) = match netpulse_native::routes() {
        Ok(routes) => (Some(routes), None),
        Err(error) => (None, Some(error.to_string())),
    };

    let target = target
        .map(str::to_string)
        .unwrap_or_else(|| context.config.diagnostics.target.clone());
    let mut options = DiagnosticOptions::new(target);
    options.probe_count = context.config.ping.count.min(4);
    options.probe_timeout = context.probe_timeout();
    options.dns_timeout = context.dns_timeout();
    options.connect_timeout = context.connect_timeout();
    options.port = context.config.diagnostics.tcp_port;
    options.skip_remote = skip_remote || context.config.diagnostics.skip_remote;
    let diagnostics = diagnostics::run(&options);

    if context.json() {
        let data = json!({
            "generated_at": status.collected_at,
            "config": {
                "path": context.config_path.display().to_string(),
                "exists": context.config_existed,
            },
            "system": {
                "hostname": status.system.hostname,
                "os": status.system.os_name,
                "os_version": status.system.os_version,
                "arch": status.system.arch,
                "availability": status.system_availability.as_str(),
            },
            "interfaces": {
                "total": status.snapshot.total,
                "truncated": status.snapshot.is_truncated(),
                "availability": status.interfaces_availability.as_str(),
                "items": status.snapshot.interfaces.iter().map(interface_json).collect::<Vec<_>>(),
            },
            "default_routes": status.default_routes.iter().map(route_json).collect::<Vec<_>>(),
            "routes_availability": status.routes_availability.as_str(),
            "route_table": routes.as_ref().map(|routes| routes.iter().map(route_json).collect::<Vec<_>>()),
            "route_table_error": routes_error,
            "dns_servers": status.dns_servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "dns_availability": status.dns_availability.as_str(),
            "diagnostics": diagnostics_json(&diagnostics),
            "warnings": status.warnings(),
            "notes": [
                "Every value in this report came from the operating system or from a probe that was sent.",
                "A failed remote check does not locate the fault; it only shows that this host did not get the expected answer."
            ],
        });
        let envelope = Envelope::new("report", data);
        let text = serde_json::to_string_pretty(&envelope).map_err(|error| {
            CoreError::Other(format!("could not serialize the report: {error}"))
        })?;
        write_or_print(context, output, &format!("{text}\n"))?;
    } else {
        let text = render_text(
            context,
            &status,
            routes.as_deref(),
            routes_error.as_deref(),
            &diagnostics,
        );
        write_or_print(context, output, &text)?;
    }

    Ok(match diagnostics.overall {
        CheckStatus::Failed => 1,
        CheckStatus::NotAvailable => 3,
        _ => 0,
    })
}

fn diagnostics_json(report: &DiagnosticReport) -> serde_json::Value {
    json!({
        "target": report.target,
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
            "details": check.details.iter().map(|(key, value)| json!({ "key": key, "value": value })).collect::<Vec<_>>(),
            "suggestion": check.suggestion,
        })).collect::<Vec<_>>(),
        "notes": report.notes,
    })
}

fn write_or_print(context: &Context, output: Option<&Path>, text: &str) -> Result<()> {
    match output {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(path, text)?;
            context.note(format!("report written to {}", path.display()));
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn render_text(
    context: &Context,
    status: &NetworkStatus,
    routes: Option<&[Route]>,
    routes_error: Option<&str>,
    diagnostics: &DiagnosticReport,
) -> String {
    let theme = &context.theme;
    let mut out = String::new();
    out.push_str(&format!("{}\n", crate::theme::wordmark(theme)));
    out.push_str(&format!("report generated {}\n", status.collected_at));

    out.push_str(&theme.heading("system"));
    out.push('\n');
    out.push_str(&format!("{:14}{}\n", "Host", status.system.hostname));
    out.push_str(&format!("{:14}{}\n", "OS", status.system.os_name));
    out.push_str(&format!("{:14}{}\n", "Version", status.system.os_version));
    out.push_str(&format!("{:14}{}\n", "Architecture", status.system.arch));
    out.push_str(&format!(
        "{:14}{}\n",
        "Configuration",
        context.config_path.display()
    ));
    out.push_str(&format!(
        "{:14}{}\n",
        "",
        if context.config_existed {
            "loaded from the file above"
        } else {
            "defaults (no file found)"
        }
    ));

    out.push_str(&theme.heading("interfaces"));
    out.push('\n');
    if status.snapshot.interfaces.is_empty() {
        out.push_str(&format!(
            "  {}\n",
            theme.paint(Tone::Yellow, "none reported")
        ));
    } else {
        let rows: Vec<Vec<String>> = status
            .snapshot
            .interfaces
            .iter()
            .map(|interface| {
                let addresses: Vec<String> = interface
                    .addresses
                    .iter()
                    .map(address_with_prefix)
                    .collect();
                vec![
                    interface.index.to_string(),
                    interface.display_name().to_string(),
                    netpulse_core::interfaces::interface_type_name(interface.if_type).to_string(),
                    netpulse_core::interfaces::link_state_label(interface.link_state).to_string(),
                    if addresses.is_empty() {
                        "—".to_string()
                    } else {
                        addresses.join(", ")
                    },
                    speed_text(interface.speed_bps),
                ]
            })
            .collect();
        out.push_str(&theme.table(
            &["#", "interface", "type", "state", "addresses", "speed"],
            &rows,
            &[
                Align::Right,
                Align::Left,
                Align::Left,
                Align::Left,
                Align::Left,
                Align::Right,
            ],
        ));
        out.push('\n');
    }

    out.push_str(&theme.heading("default gateway"));
    out.push('\n');
    if status.default_routes.is_empty() {
        out.push_str("  none reported\n");
    } else {
        for route in &status.default_routes {
            out.push_str(&format!(
                "  {} via interface {} (metric {})\n",
                route.gateway, route.interface_index, route.metric
            ));
        }
    }

    out.push_str(&theme.heading("dns resolvers"));
    out.push('\n');
    if status.dns_servers.is_empty() {
        out.push_str("  none reported\n");
    } else {
        for server in &status.dns_servers {
            out.push_str(&format!("  {server}\n"));
        }
    }

    out.push_str(&theme.heading("route table"));
    out.push('\n');
    match routes {
        Some(routes) if !routes.is_empty() => {
            let rows: Vec<Vec<String>> = routes
                .iter()
                .take(60)
                .map(|route| {
                    vec![
                        format!("{}/{}", route.destination, route.prefix_len),
                        route.gateway.to_string(),
                        route
                            .interface_name
                            .clone()
                            .unwrap_or_else(|| interface_name(status, route.interface_index)),
                        route.metric.to_string(),
                    ]
                })
                .collect();
            out.push_str(&theme.table(
                &["destination", "gateway", "interface", "metric"],
                &rows,
                &[Align::Left, Align::Left, Align::Left, Align::Right],
            ));
            out.push('\n');
            if routes.len() > 60 {
                out.push_str(&format!(
                    "  {}\n",
                    theme.dim(format!(
                        "{} more routes are not shown; use `netpulse route` or the TUI",
                        routes.len() - 60
                    ))
                ));
            }
        }
        Some(_) => out.push_str("  none reported\n"),
        None => out.push_str(&format!(
            "  {}\n",
            theme.paint(
                Tone::Yellow,
                format!(
                    "not available: {}",
                    routes_error.unwrap_or("unknown reason")
                )
            )
        )),
    }

    out.push_str(&theme.heading("diagnostics"));
    out.push('\n');
    for check in &diagnostics.checks {
        out.push_str(&format!(
            "  {} {:<24} {}\n",
            badge(theme, check.status),
            check.name,
            check.summary
        ));
    }
    out.push_str(&format!(
        "\n  overall: {} — {}\n",
        diagnostics.overall.as_str(),
        diagnostics.summary()
    ));

    let warnings = status.warnings();
    if !warnings.is_empty() {
        out.push_str(&theme.heading("warnings"));
        out.push('\n');
        for warning in warnings {
            out.push_str(&format!("  {}\n", theme.wrap(&warning, 2)));
        }
    }

    out.push_str(&theme.heading("notes"));
    out.push('\n');
    for note in &diagnostics.notes {
        out.push_str(&format!("  {}\n", theme.wrap(note, 2)));
    }
    out
}

fn interface_name(status: &NetworkStatus, index: u32) -> String {
    status
        .snapshot
        .interfaces
        .iter()
        .find(|interface| interface.index == index)
        .map(|interface| interface.display_name().to_string())
        .unwrap_or_else(|| format!("index {index}"))
}
