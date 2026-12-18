//! `netpulse dns`: timed lookups with explicit record and attempt data.

use std::net::IpAddr;

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::dns::{DnsOutcome, QueryType, Resolver, validate_name};
use netpulse_core::error::CoreError;
use netpulse_core::report::millis;

use crate::cli::DnsTypeArg;
use crate::commands::Context;
use crate::theme::{Align, Tone};

/// Runs the command and returns its exit code.
pub fn run(
    context: &Context,
    name: &str,
    record: DnsTypeArg,
    servers: &[IpAddr],
    reverse: bool,
    port: u16,
) -> Result<u8> {
    if port == 0 {
        return Err(CoreError::Other(
            "the resolver port must be between 1 and 65535".to_string(),
        ));
    }
    let timeout = context.dns_timeout();
    // Validate the input first: a bad name or address is a usage error even
    // on a host where no resolver is configured.
    let input = parse_query_input(name, reverse)?;
    let resolver = build_resolver(servers, port, timeout)?;

    let query_types: Vec<QueryType> = match &input {
        QueryInput::Reverse(_) => vec![QueryType::Ptr],
        QueryInput::Name(_) => match record {
            DnsTypeArg::A => vec![QueryType::A],
            DnsTypeArg::Aaaa => vec![QueryType::Aaaa],
            DnsTypeArg::Both => vec![QueryType::A, QueryType::Aaaa],
        },
    };

    let mut outcomes: Vec<DnsOutcome> = Vec::new();
    for query_type in query_types {
        let outcome = match &input {
            QueryInput::Reverse(address) => resolver.query_reverse(*address)?,
            QueryInput::Name(canonical) => resolver.query(canonical, query_type)?,
        };
        outcomes.push(outcome);
    }

    let successes = outcomes
        .iter()
        .filter(|outcome| outcome.is_success())
        .count();
    let theme = &context.theme;

    if context.json() {
        let queries: Vec<serde_json::Value> = outcomes
            .iter()
            .map(|outcome| {
                json!({
                    "name": outcome.name,
                    "type": outcome.query_type.label(),
                    "duration_ms": millis(Some(outcome.duration)),
                    "server": outcome.server.map(|server| server.to_string()),
                    "response_code": outcome.response_code.map(|code| code.as_str()),
                    "truncated": outcome.truncated,
                    "success": outcome.is_success(),
                    "failure": outcome.failure.as_ref().map(|failure| json!({
                        "category": failure.category(),
                        "message": failure.summary(),
                    })),
                    "answers": outcome.answers.iter().map(|answer| json!({
                        "name": answer.name,
                        "ttl": answer.ttl,
                        "type": answer.data.type_label(),
                        "data": answer.data.text(),
                    })).collect::<Vec<_>>(),
                    "attempts": outcome.attempts.iter().map(|attempt| json!({
                        "server": attempt.server.to_string(),
                        "duration_ms": millis(Some(attempt.duration)),
                        "response_code": attempt.response_code.map(|code| code.as_str()),
                        "error": attempt.error,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        context.emit_json(
            "dns",
            json!({
                "servers": resolver.servers().iter().map(ToString::to_string).collect::<Vec<_>>(),
                "port": resolver.port(),
                "timeout_ms": timeout.as_millis() as u64,
                "queries": queries,
                "notes": [
                    "Durations come from a monotonic clock around the UDP exchange.",
                    "A timeout is a measurement result, not proof that the name does not exist."
                ],
            }),
        );
        return Ok(if successes > 0 { 0 } else { 1 });
    }

    context.header();
    for outcome in &outcomes {
        println!(
            "{}",
            theme.heading(format!("{} · {}", outcome.name, outcome.query_type.label()))
        );
        if let Some(server) = outcome.server {
            print_row("server", &format!("{server}:{}", resolver.port()));
        } else if let Some(first) = resolver.servers().first() {
            print_row(
                "server",
                &format!("{first}:{} (no answer)", resolver.port()),
            );
        }
        match outcome.response_code {
            Some(code) => print_row(
                "status",
                &format!("{} ({})", code.as_str(), code.explanation()),
            ),
            None => print_row("status", "no response"),
        }
        print_row(
            "duration",
            &format!("{:.3} ms", outcome.duration.as_secs_f64() * 1_000.0),
        );
        if outcome.truncated {
            print_row("truncated", "yes (the UDP response was cut short)");
        }
        if let Some(failure) = &outcome.failure {
            print_row("failure", &failure.summary());
        }

        if !outcome.answers.is_empty() {
            println!("{}", theme.heading("answers"));
            let rows: Vec<Vec<String>> = outcome
                .answers
                .iter()
                .map(|answer| {
                    vec![
                        answer.name.clone(),
                        answer.ttl.to_string(),
                        answer.data.type_label().to_string(),
                        answer.data.text(),
                    ]
                })
                .collect();
            println!(
                "{}",
                theme.table(
                    &["name", "ttl", "type", "data"],
                    &rows,
                    &[Align::Left, Align::Right, Align::Left, Align::Left]
                )
            );
        }

        if outcome.failure.is_some() && !outcome.attempts.is_empty() {
            println!("{}", theme.heading("attempts"));
            let rows: Vec<Vec<String>> = outcome
                .attempts
                .iter()
                .map(|attempt| {
                    vec![
                        attempt.server.to_string(),
                        format!("{:.1} ms", attempt.duration.as_secs_f64() * 1_000.0),
                        attempt
                            .response_code
                            .map(|code| code.as_str().to_string())
                            .or_else(|| attempt.error.clone())
                            .unwrap_or_else(|| "no detail".to_string()),
                    ]
                })
                .collect();
            println!(
                "{}",
                theme.table(
                    &["server", "duration", "result"],
                    &rows,
                    &[Align::Left, Align::Right, Align::Left]
                )
            );
        }
    }

    if successes > 0 {
        let addresses: Vec<String> = outcomes
            .iter()
            .flat_map(|outcome| outcome.addresses())
            .map(|address| address.to_string())
            .collect();
        if !addresses.is_empty() {
            println!();
            println!("{} {}", theme.paint(Tone::Green, "→"), addresses.join(", "));
        }
    } else {
        println!();
        println!(
            "{}",
            theme.dim("No record was returned. Check the name, the resolver and the network path.")
        );
    }

    Ok(if successes > 0 { 0 } else { 1 })
}

fn print_row(label: &str, value: &str) {
    println!("{:14}{value}", format!("{label} "));
}

/// Validated query input.
enum QueryInput {
    /// A DNS name in canonical form.
    Name(String),
    /// An address for a reverse lookup.
    Reverse(IpAddr),
}

/// Checks the user input before any resolver is selected.
///
/// For a reverse lookup the input must be an IP address; for a normal lookup it
/// must be a valid DNS name, returned in canonical form.
fn parse_query_input(name: &str, reverse: bool) -> Result<QueryInput> {
    if reverse {
        let address = name.parse::<IpAddr>().map_err(|_| {
            CoreError::Other(format!(
                "`{name}` is not an IP address; --reverse needs an address"
            ))
        })?;
        return Ok(QueryInput::Reverse(address));
    }
    let canonical = validate_name(name).map_err(|reason| CoreError::DnsName {
        name: name.to_string(),
        reason,
    })?;
    Ok(QueryInput::Name(canonical))
}

fn build_resolver(servers: &[IpAddr], port: u16, timeout: std::time::Duration) -> Result<Resolver> {
    if !servers.is_empty() {
        return Ok(Resolver::with_port(servers.to_vec(), port, timeout, 1));
    }
    match Resolver::system(timeout) {
        (Some(resolver), _) if port == 53 => Ok(resolver),
        (Some(resolver), _) => Ok(Resolver::with_port(
            resolver.servers().to_vec(),
            port,
            timeout,
            1,
        )),
        (None, reason) => Err(CoreError::Unavailable(format!(
            "no DNS resolver is usable: {}",
            reason.unwrap_or_else(|| "the operating system reports none".to_string())
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpulse_core::dns::QueryType;

    #[test]
    fn resolver_uses_the_requested_port() {
        let resolver = build_resolver(
            &["127.0.0.1".parse().unwrap()],
            5353,
            std::time::Duration::from_millis(500),
        )
        .unwrap();
        assert_eq!(resolver.port(), 5353);
        assert_eq!(resolver.servers().len(), 1);
    }

    #[test]
    fn query_input_is_validated_and_normalised() {
        assert!(matches!(
            parse_query_input("not a valid name", false),
            Err(CoreError::DnsName { .. })
        ));
        assert!(matches!(
            parse_query_input("not-an-address", true),
            Err(CoreError::Other(_))
        ));
        match parse_query_input("192.0.2.7", true).unwrap() {
            QueryInput::Reverse(address) => {
                assert_eq!(address, "192.0.2.7".parse::<IpAddr>().unwrap())
            }
            QueryInput::Name(_) => panic!("a reverse lookup must return an address"),
        }
        match parse_query_input("Example.COM", false).unwrap() {
            QueryInput::Name(canonical) => assert_eq!(canonical, "example.com"),
            QueryInput::Reverse(_) => panic!("a normal lookup must return a name"),
        }
    }

    #[test]
    fn query_type_labels_are_stable() {
        assert_eq!(QueryType::A.label(), "A");
        assert_eq!(QueryType::Aaaa.label(), "AAAA");
        assert_eq!(QueryType::Ptr.label(), "PTR");
    }
}
