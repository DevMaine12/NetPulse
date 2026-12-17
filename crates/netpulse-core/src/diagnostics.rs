//! The combined diagnostics engine.
//!
//! Each check answers one question with a measurement from the operating system
//! or from a probe. Checks that cannot run are marked `NotAvailable` instead of
//! being skipped silently, and every check explains what it measured and what to
//! try next.
//!
//! The engine deliberately avoids conclusions it cannot support:
//! * an interface being up does not imply internet access,
//! * a failed ICMP probe does not imply a dead host,
//! * a failed DNS lookup does not imply a broken uplink,
//! * nothing is attributed to the ISP.

use std::net::IpAddr;
use std::time::Duration;

use crate::connectivity::{self, PingConfig, TcpCheckConfig, TcpCheckOutcome, ping, tcp};
use crate::dns::{DnsOutcome, QueryType, Resolver};
use crate::status::NetworkStatus;
use crate::time;

/// Classification of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    /// The measured state is as expected.
    Pass,
    /// Something is degraded or unknown but not proven broken.
    Warning,
    /// A measured state prevents the expected function.
    Failed,
    /// The check could not run on this platform or needs information that the
    /// operating system does not provide.
    NotAvailable,
}

impl CheckStatus {
    /// Stable identifier for JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warning => "warning",
            Self::Failed => "failed",
            Self::NotAvailable => "not-available",
        }
    }

    /// True only for `Failed`.
    pub fn is_failure(self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// One diagnostic check.
#[derive(Debug, Clone)]
pub struct DiagnosticCheck {
    /// Stable identifier.
    pub id: String,
    /// Short title.
    pub name: String,
    /// Classification.
    pub status: CheckStatus,
    /// What was measured, in one sentence.
    pub summary: String,
    /// Measured facts, in display order.
    pub details: Vec<(String, String)>,
    /// Suggested next step, when there is one.
    pub suggestion: Option<String>,
}

impl DiagnosticCheck {
    /// Builds a check.
    pub fn new(id: &str, name: &str, status: CheckStatus, summary: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            status,
            summary: summary.into(),
            details: Vec::new(),
            suggestion: None,
        }
    }

    /// Adds one measured fact.
    pub fn detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.push((key.into(), value.into()));
        self
    }

    /// Replaces the summary text.
    pub fn summary(mut self, text: impl Into<String>) -> Self {
        self.summary = text.into();
        self
    }

    /// Adds a suggestion.
    pub fn suggest(mut self, text: impl Into<String>) -> Self {
        self.suggestion = Some(text.into());
        self
    }
}

/// Options for a diagnostics run.
#[derive(Debug, Clone)]
pub struct DiagnosticOptions {
    /// Name or address of the connectivity target.
    pub target: String,
    /// Number of ICMP probes per target.
    pub probe_count: u16,
    /// Timeout for one ICMP probe.
    pub probe_timeout: Duration,
    /// Timeout for one DNS query.
    pub dns_timeout: Duration,
    /// Timeout for one TCP connection.
    pub connect_timeout: Duration,
    /// TCP port for the endpoint check.
    pub port: u16,
    /// Prefer IPv6 when a name resolves to both families.
    pub prefer_ipv6: bool,
    /// Skip checks that need a remote endpoint.
    pub skip_remote: bool,
    /// Resolver to use instead of the system list.
    pub resolver: Option<Resolver>,
}

impl DiagnosticOptions {
    /// Builds options for a target with conservative defaults.
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            probe_count: 3,
            probe_timeout: Duration::from_millis(1_000),
            dns_timeout: Duration::from_millis(3_000),
            connect_timeout: Duration::from_millis(3_000),
            port: 443,
            prefer_ipv6: false,
            skip_remote: false,
            resolver: None,
        }
    }
}

/// The complete diagnostics report.
#[derive(Debug, Clone)]
pub struct DiagnosticReport {
    /// Connectivity target.
    pub target: String,
    /// Checks in display order.
    pub checks: Vec<DiagnosticCheck>,
    /// Overall classification.
    pub overall: CheckStatus,
    /// RFC 3339 time of the run.
    pub generated_at: String,
    /// Notes that apply to the whole report.
    pub notes: Vec<String>,
}

impl DiagnosticReport {
    /// Number of checks with a given status.
    pub fn count(&self, status: CheckStatus) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    }

    /// One sentence that describes the overall result.
    pub fn summary(&self) -> String {
        let failed = self.count(CheckStatus::Failed);
        let warnings = self.count(CheckStatus::Warning);
        let unavailable = self.count(CheckStatus::NotAvailable);
        match self.overall {
            CheckStatus::Pass => "all executed checks passed".to_string(),
            CheckStatus::Warning => {
                format!("{warnings} warning(s), {failed} failed, {unavailable} not available")
            }
            CheckStatus::Failed => format!("{failed} check(s) failed, {warnings} warning(s)"),
            CheckStatus::NotAvailable => "no check could be completed".to_string(),
        }
    }
}

/// Classifies an ICMP check, taking the TCP result into account.
///
/// A destination that blocks ICMP but accepts TCP is reachable; that must not be
/// reported as a failure. An unavailable ICMP facility is not a network verdict.
pub fn classify_icmp(
    reachable: bool,
    tcp_connected: Option<bool>,
    unavailable: bool,
) -> CheckStatus {
    if unavailable {
        return CheckStatus::NotAvailable;
    }
    if reachable {
        return CheckStatus::Pass;
    }
    match tcp_connected {
        Some(true) => CheckStatus::Warning,
        _ => CheckStatus::Failed,
    }
}

/// Classifies a TCP connection attempt.
///
/// A refused connection means the host answered, which is useful evidence even
/// though the port is closed.
pub fn classify_tcp(outcome: &TcpCheckOutcome) -> CheckStatus {
    if outcome.connected {
        return CheckStatus::Pass;
    }
    match outcome.error.as_deref() {
        Some(text) if text.contains("refused") => CheckStatus::Warning,
        _ => CheckStatus::Failed,
    }
}

/// Classifies a DNS lookup.
pub fn classify_dns(outcome: &DnsOutcome) -> CheckStatus {
    if outcome.is_success() {
        CheckStatus::Pass
    } else {
        CheckStatus::Failed
    }
}

/// Combines check statuses into the overall status.
pub fn overall_status(checks: &[DiagnosticCheck]) -> CheckStatus {
    if checks.is_empty() {
        return CheckStatus::NotAvailable;
    }
    if checks
        .iter()
        .any(|check| check.status == CheckStatus::Failed)
    {
        return CheckStatus::Failed;
    }
    if checks
        .iter()
        .any(|check| check.status == CheckStatus::Warning)
    {
        return CheckStatus::Warning;
    }
    if checks
        .iter()
        .all(|check| check.status == CheckStatus::NotAvailable)
    {
        return CheckStatus::NotAvailable;
    }
    CheckStatus::Pass
}

fn interface_label(interface: &crate::interfaces::Interface) -> String {
    format!("{} (index {})", interface.display_name(), interface.index)
}

fn address_with_prefix(address: &crate::interfaces::InterfaceAddress) -> String {
    match address.prefix_len {
        Some(prefix) => format!("{}/{}", address.address, prefix),
        None => format!("{} (prefix length not reported)", address.address),
    }
}

fn check_interfaces(status: &NetworkStatus) -> DiagnosticCheck {
    if let Some(reason) = status.interfaces_availability.reason() {
        return DiagnosticCheck::new(
            "interfaces",
            "Network interfaces",
            CheckStatus::NotAvailable,
            format!("The interface table could not be read: {reason}"),
        )
        .suggest(
            "Run `netpulse interfaces` with debug logging to see the operating system error.",
        );
    }
    let total = status.snapshot.interfaces.len();
    let up: Vec<&crate::interfaces::Interface> = status
        .snapshot
        .interfaces
        .iter()
        .filter(|interface| interface.link_state.is_up() && !interface.is_loopback())
        .collect();
    let mut check = DiagnosticCheck::new(
        "interfaces",
        "Network interfaces",
        if up.is_empty() {
            CheckStatus::Failed
        } else {
            CheckStatus::Pass
        },
        if up.is_empty() {
            format!("{total} interface(s) reported, but none other than loopback is up")
        } else {
            format!(
                "{total} interface(s) reported, {} up and not loopback",
                up.len()
            )
        },
    );
    for interface in &up {
        check = check.detail(
            interface_label(interface),
            format!("{} addresses", interface.addresses.len()),
        );
    }
    if up.is_empty() {
        check = check.suggest(
            "Enable the adapter or connect the cable or Wi-Fi link, then run `netpulse interfaces --all`.",
        );
    }
    check
}

fn check_link(status: &NetworkStatus) -> DiagnosticCheck {
    let Some(interface) = status.primary_interface() else {
        return DiagnosticCheck::new(
            "link",
            "Primary link",
            CheckStatus::NotAvailable,
            "No interface is available to report a link state.",
        );
    };
    let label = interface_label(interface);
    let mut check = DiagnosticCheck::new(
        "link",
        "Primary link",
        if interface.link_state.is_up() && !interface.addresses.is_empty() {
            CheckStatus::Pass
        } else if interface.link_state.is_up() {
            CheckStatus::Warning
        } else {
            CheckStatus::Failed
        },
        if interface.link_state.is_up() {
            format!(
                "{label} is up with {} address(es)",
                interface.addresses.len()
            )
        } else {
            format!("{label} reports link state `{}`", interface.link_state)
        },
    )
    .detail("Interface", label)
    .detail("Link state", interface.link_state.as_str())
    .detail(
        "Administrative state",
        match interface.admin_up {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "not reported",
        },
    )
    .detail(
        "Carrier",
        match interface.has_carrier {
            Some(true) => "detected",
            Some(false) => "not detected",
            None => "not reported",
        },
    );
    if let Some(speed) = interface.speed_mbps() {
        check = check.detail("Link speed", format!("{speed} Mbit/s"));
    }
    if let Some(mtu) = interface.mtu {
        check = check.detail("MTU", format!("{mtu} bytes"));
    }
    if !interface.link_state.is_up() {
        check = check.suggest("Check the adapter state, the cable and the Wi-Fi association.");
    } else if interface.addresses.is_empty() {
        check = check
            .suggest("The link is up but has no address. Check DHCP or the static configuration.");
    }
    check
}

fn check_ipv4(status: &NetworkStatus) -> DiagnosticCheck {
    let mut addresses: Vec<String> = Vec::new();
    let mut link_local_only = true;
    let mut interface_count = 0usize;
    for interface in status
        .snapshot
        .interfaces
        .iter()
        .filter(|interface| !interface.is_loopback())
    {
        let mut found = false;
        for address in interface.ipv4() {
            found = true;
            if let IpAddr::V4(v4) = address.address {
                if !v4.is_link_local() {
                    link_local_only = false;
                }
            }
            addresses.push(format!(
                "{} on {}",
                address_with_prefix(address),
                interface.display_name()
            ));
        }
        if found {
            interface_count += 1;
        }
    }
    let ipv6_count: usize = status
        .snapshot
        .interfaces
        .iter()
        .filter(|interface| !interface.is_loopback())
        .map(|interface| interface.ipv6().count())
        .sum();

    if addresses.is_empty() {
        if ipv6_count > 0 {
            return DiagnosticCheck::new(
                "ipv4-config",
                "Local IP configuration",
                CheckStatus::Warning,
                format!("No IPv4 address is configured; {ipv6_count} IPv6 address(es) are present."),
            )
            .detail("IPv6 addresses", ipv6_count.to_string())
            .suggest("IPv4-only targets will not be reachable from this host. Check the IPv4 configuration if that is not intended.");
        }
        return DiagnosticCheck::new(
            "ipv4-config",
            "Local IP configuration",
            CheckStatus::Failed,
            "No non-loopback IPv4 or IPv6 address is configured.",
        )
        .suggest("Check DHCP or the static address configuration for the active interface.");
    }

    let mut check = DiagnosticCheck::new(
        "ipv4-config",
        "Local IP configuration",
        if link_local_only {
            CheckStatus::Warning
        } else {
            CheckStatus::Pass
        },
        format!(
            "{} IPv4 address(es) on {interface_count} interface(s)",
            addresses.len()
        ),
    );
    for address in &addresses {
        check = check.detail("Address", address.clone());
    }
    if link_local_only {
        check = check
            .detail("Scope", "only 169.254.0.0/16 link-local addresses")
            .suggest("A link-local address usually means DHCP did not complete. Check the DHCP server or renew the lease.");
    }
    check
}

fn check_default_route(status: &NetworkStatus) -> DiagnosticCheck {
    if let Some(reason) = status.routes_availability.reason() {
        return DiagnosticCheck::new(
            "default-route",
            "Default gateway",
            CheckStatus::NotAvailable,
            format!("The route table is not available: {reason}"),
        );
    }
    let gateways = status.gateways();
    if gateways.is_empty() {
        return DiagnosticCheck::new(
            "default-route",
            "Default gateway",
            CheckStatus::Warning,
            "No default route (destination prefix length 0) with a gateway was reported.",
        )
        .suggest(
            "If this host must reach other networks, check the default gateway configuration.",
        );
    }
    let mut check = DiagnosticCheck::new(
        "default-route",
        "Default gateway",
        CheckStatus::Pass,
        format!("{} default gateway route(s) configured", gateways.len()),
    );
    for (index, gateway) in gateways.iter().enumerate() {
        let mut value = gateway.to_string();
        if let Some(route) = status
            .default_routes
            .iter()
            .find(|route| route.gateway == *gateway)
        {
            if let Some(name) = &route.interface_name {
                value.push_str(&format!(" via {name}"));
            }
            value.push_str(&format!(" (metric {})", route.metric));
        }
        check = check.detail(format!("Gateway {}", index + 1), value);
    }
    check
}

fn check_dns_config(status: &NetworkStatus) -> DiagnosticCheck {
    if let Some(reason) = status.dns_availability.reason() {
        return DiagnosticCheck::new(
            "dns-config",
            "DNS configuration",
            CheckStatus::NotAvailable,
            format!("The DNS server list could not be read: {reason}"),
        );
    }
    if status.dns_servers.is_empty() {
        return DiagnosticCheck::new(
            "dns-config",
            "DNS configuration",
            CheckStatus::Failed,
            "No DNS server is configured on the interfaces that are operationally up.",
        )
        .suggest("Configure a resolver (for example through DHCP or the network manager), then run `netpulse dns <name>`.");
    }
    let mut check = DiagnosticCheck::new(
        "dns-config",
        "DNS configuration",
        CheckStatus::Pass,
        format!("{} DNS server(s) configured", status.dns_servers.len()),
    );
    for (index, server) in status.dns_servers.iter().enumerate() {
        check = check.detail(format!("Resolver {}", index + 1), server.to_string());
    }
    check
}

fn check_gateway(gateway: IpAddr, options: &DiagnosticOptions) -> DiagnosticCheck {
    let config = PingConfig {
        count: options.probe_count.min(3),
        timeout: options.probe_timeout,
        interval: Duration::from_millis(150),
        max_ttl: 64,
    };
    let target = gateway.to_string();
    match ping::ping(&target, &config, gateway.is_ipv6()) {
        Err(error) => DiagnosticCheck::new(
            "gateway-reachability",
            "Gateway reachability",
            CheckStatus::NotAvailable,
            format!("ICMP echo could not be used: {error}"),
        ),
        Ok(outcome) if outcome.is_reachable() => {
            let mut check = DiagnosticCheck::new(
                "gateway-reachability",
                "Gateway reachability",
                CheckStatus::Pass,
                format!(
                    "{} answered {} of {} echo request(s)",
                    gateway, outcome.stats.received, outcome.stats.sent
                ),
            )
            .detail("Method", outcome.method_note());
            if let Some(average) = outcome.stats.average {
                check = check.detail(
                    "Average RTT",
                    format!("{:.2} ms", average.as_secs_f64() * 1_000.0),
                );
            }
            check.detail(
                "Packet loss",
                format!("{:.1}%", outcome.stats.loss_percent()),
            )
        }
        Ok(outcome) => {
            let mut check = DiagnosticCheck::new(
                "gateway-reachability",
                "Gateway reachability",
                CheckStatus::Warning,
                format!(
                    "{} did not answer {} echo request(s)",
                    gateway, outcome.stats.sent
                ),
            )
            .detail("Method", outcome.method_note())
            .detail("Packet loss", "100.0%");
            for sample in outcome
                .samples
                .iter()
                .filter_map(|sample| sample.status.detail())
            {
                check = check.detail("ICMP status", sample.to_string());
            }
            check.suggest(
                "Many gateways block or rate-limit ICMP. This result alone does not prove a fault. The endpoint checks below give a second opinion.",
            )
        }
    }
}

fn check_dns_resolution(options: &DiagnosticOptions) -> DiagnosticCheck {
    let (resolver, missing) = match &options.resolver {
        Some(resolver) => (Some(resolver.clone()), None),
        None => Resolver::system(options.dns_timeout),
    };
    let Some(resolver) = resolver else {
        return DiagnosticCheck::new(
            "dns-resolution",
            "DNS resolution",
            CheckStatus::Failed,
            format!(
                "No resolver is available: {}",
                missing.unwrap_or_else(|| "the operating system reports none".to_string())
            ),
        )
        .suggest("Configure a resolver, or pass `--server <address>` to test one directly.");
    };

    let mut check = DiagnosticCheck::new("dns-resolution", "DNS resolution", CheckStatus::Pass, "");
    let mut outcomes: Vec<DnsOutcome> = Vec::new();
    for query_type in [QueryType::A, QueryType::Aaaa] {
        match resolver.query(&options.target, query_type) {
            Ok(outcome) => {
                let server = outcome
                    .server
                    .map(|server| server.to_string())
                    .unwrap_or_else(|| "none".to_string());
                let code = outcome
                    .response_code
                    .map(|code| code.as_str().to_string())
                    .unwrap_or_else(|| "no response".to_string());
                let summary = outcome.summary();
                check = check.detail(
                    query_type.label(),
                    format!(
                        "{} in {:.1} ms from {server}: {code} ({summary})",
                        if outcome.is_success() {
                            "answer"
                        } else {
                            "failure"
                        },
                        outcome.duration.as_secs_f64() * 1_000.0,
                    ),
                );
                outcomes.push(outcome);
            }
            Err(error) => {
                check = check.detail(query_type.label(), error.to_string());
            }
        }
    }
    let successes = outcomes
        .iter()
        .filter(|outcome| outcome.is_success())
        .count();
    if successes > 0 {
        let addresses: Vec<String> = outcomes
            .iter()
            .flat_map(|outcome| outcome.addresses())
            .map(|address| address.to_string())
            .collect();
        return check
            .summary(format!(
                "{} resolved through the configured resolver: {}",
                options.target,
                addresses.join(", ")
            ))
            .detail(
                "Resolver",
                resolver
                    .servers()
                    .iter()
                    .map(|server| server.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            );
    }

    let first_failure = outcomes.first().and_then(|outcome| outcome.failure.clone());
    let summary = match &first_failure {
        Some(failure) => format!("{} did not resolve: {}", options.target, failure.summary()),
        None => format!("{} could not be resolved", options.target),
    };
    check = check.summary(summary).detail(
        "Resolver",
        resolver
            .servers()
            .iter()
            .map(|server| server.to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    match first_failure {
        Some(crate::dns::DnsFailure::Service(crate::dns::ResponseCode::NameError)) => check.suggest(
            "The resolver reports that the name does not exist. Check the target name or use an address.",
        ),
        Some(crate::dns::DnsFailure::Timeout) => check.suggest(
            "The resolver did not answer. Test another resolver with `netpulse dns <name> --server 1.1.1.1`.",
        ),
        Some(crate::dns::DnsFailure::NoResolver) => {
            check.suggest("No resolver is configured. Set one through the network manager.")
        }
        _ => check.suggest("Run `netpulse dns <name>` to see each configured resolver separately."),
    }
}

fn check_endpoint(options: &DiagnosticOptions) -> Vec<DiagnosticCheck> {
    let resolved = match connectivity::resolve_target(&options.target, options.prefer_ipv6) {
        Ok(resolved) => resolved,
        Err(error) => {
            return vec![
                DiagnosticCheck::new(
                    "target-resolution",
                    "Target resolution",
                    CheckStatus::Failed,
                    format!("The connectivity target could not be resolved: {error}"),
                )
                .suggest("Check the target name, or pass an address instead."),
            ];
        }
    };

    let tcp_outcome = tcp::tcp_check(
        &resolved.address.to_string(),
        &TcpCheckConfig {
            port: options.port,
            timeout: options.connect_timeout,
        },
        options.prefer_ipv6,
    );

    let ping_config = PingConfig {
        count: options.probe_count,
        timeout: options.probe_timeout,
        interval: Duration::from_millis(150),
        max_ttl: 64,
    };
    let ping_outcome = ping::ping(
        &resolved.address.to_string(),
        &ping_config,
        resolved.address.is_ipv6(),
    );

    let tcp_connected = tcp_outcome.as_ref().ok().map(|outcome| outcome.connected);
    let mut checks: Vec<DiagnosticCheck> = Vec::new();

    let mut icmp_check = match &ping_outcome {
        Err(error) => {
            let unavailable =
                error.is_unavailable() || matches!(error, crate::error::CoreError::Permission(_));
            DiagnosticCheck::new(
                "icmp-echo",
                "ICMP echo to target",
                classify_icmp(false, tcp_connected, unavailable),
                if unavailable {
                    format!("ICMP echo is not available: {error}")
                } else {
                    format!("The ICMP echo test could not run: {error}")
                },
            )
        }
        Ok(outcome) => {
            let reachable = outcome.is_reachable();
            let mut check = DiagnosticCheck::new(
                "icmp-echo",
                "ICMP echo to target",
                classify_icmp(reachable, tcp_connected, false),
                if reachable {
                    format!(
                        "{} answered {} of {} echo request(s) to {}",
                        outcome.target,
                        outcome.stats.received,
                        outcome.stats.sent,
                        resolved.address
                    )
                } else {
                    format!(
                        "{} did not answer {} echo request(s) to {}",
                        outcome.target, outcome.stats.sent, resolved.address
                    )
                },
            )
            .detail("Address", resolved.address.to_string())
            .detail("Method", outcome.method_note())
            .detail(
                "Packet loss",
                format!("{:.1}%", outcome.stats.loss_percent()),
            );
            if let Some(average) = outcome.stats.average {
                check = check.detail(
                    "Average RTT",
                    format!("{:.2} ms", average.as_secs_f64() * 1_000.0),
                );
            }
            if reachable && tcp_connected == Some(true) {
                check = check.detail("Second opinion", "TCP connection also succeeded");
            }
            if !reachable && tcp_connected == Some(true) {
                check = check.suggest(
                    "TCP succeeded while ICMP got no reply. ICMP is often filtered; the endpoint is reachable.",
                );
            } else if !reachable {
                check = check.suggest(
                    "No ICMP reply does not prove that the host is down. Firewalls and rate limits cause the same result.",
                );
            }
            check
        }
    };
    if let Ok(outcome) = &ping_outcome {
        if outcome.mixed_responders {
            icmp_check = icmp_check.detail(
                "Note",
                "replies came from several addresses; latency figures are ambiguous",
            );
        }
    }
    checks.push(icmp_check);

    let tcp_check = match tcp_outcome {
        Err(error) => {
            let unavailable =
                error.is_unavailable() || matches!(error, crate::error::CoreError::Permission(_));
            DiagnosticCheck::new(
                "tcp-connect",
                "TCP endpoint",
                if unavailable {
                    CheckStatus::NotAvailable
                } else {
                    CheckStatus::Failed
                },
                format!("The TCP check could not run: {error}"),
            )
        }
        Ok(outcome) => {
            let status = classify_tcp(&outcome);
            let mut check = DiagnosticCheck::new(
                "tcp-connect",
                "TCP endpoint",
                status,
                if outcome.connected {
                    format!(
                        "{}:{} accepted a connection in {:.1} ms",
                        outcome.address,
                        outcome.port,
                        outcome.duration.as_secs_f64() * 1_000.0
                    )
                } else {
                    format!(
                        "{}:{} did not accept a connection: {}",
                        outcome.address,
                        outcome.port,
                        outcome
                            .error
                            .clone()
                            .unwrap_or_else(|| "no detail".to_string())
                    )
                },
            )
            .detail("Address", outcome.address.to_string())
            .detail("Port", outcome.port.to_string())
            .detail("Attempts", outcome.attempts.len().to_string())
            .detail("No application data", "only a TCP handshake was performed");
            if status == CheckStatus::Warning {
                check = check.suggest(
                    "The host answered but the port is closed. The endpoint is reachable; the service may be stopped.",
                );
            } else if status == CheckStatus::Failed {
                check = check.suggest(
                    "A firewall may filter the port, or the service may be down. This result does not locate the fault.",
                );
            }
            check
        }
    };
    checks.push(tcp_check);
    checks
}

/// Runs the diagnostics suite.
pub fn run(options: &DiagnosticOptions) -> DiagnosticReport {
    let status = crate::status::gather();
    let mut checks: Vec<DiagnosticCheck> = vec![
        check_interfaces(&status),
        check_link(&status),
        check_ipv4(&status),
        check_default_route(&status),
        check_dns_config(&status),
    ];

    if !options.skip_remote {
        if let Some(gateway) = status.gateways().first().copied() {
            checks.push(check_gateway(gateway, options));
        } else {
            checks.push(DiagnosticCheck::new(
                "gateway-reachability",
                "Gateway reachability",
                CheckStatus::NotAvailable,
                "No default gateway is configured, so it could not be probed.",
            ));
        }
        checks.push(check_dns_resolution(options));
        checks.extend(check_endpoint(options));
    }

    let overall = overall_status(&checks);
    DiagnosticReport {
        target: options.target.clone(),
        checks,
        overall,
        generated_at: time::now_rfc3339(),
        notes: vec![
            "NetPulse reports only what this host can measure. A failed remote check does not locate the fault."
                .to_string(),
            "ICMP and TCP results depend on firewall policy. A filtered probe is not proof that a host is offline."
                .to_string(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{DnsFailure, QueryType};

    fn check(status: CheckStatus) -> DiagnosticCheck {
        DiagnosticCheck::new("id", "name", status, "summary")
    }

    #[test]
    fn overall_follows_the_worst_result() {
        assert_eq!(overall_status(&[]), CheckStatus::NotAvailable);
        assert_eq!(
            overall_status(&[check(CheckStatus::Pass)]),
            CheckStatus::Pass
        );
        assert_eq!(
            overall_status(&[check(CheckStatus::Pass), check(CheckStatus::Warning)]),
            CheckStatus::Warning
        );
        assert_eq!(
            overall_status(&[check(CheckStatus::Warning), check(CheckStatus::Failed)]),
            CheckStatus::Failed
        );
        assert_eq!(
            overall_status(&[check(CheckStatus::Pass), check(CheckStatus::NotAvailable)]),
            CheckStatus::Pass
        );
        assert_eq!(
            overall_status(&[check(CheckStatus::NotAvailable)]),
            CheckStatus::NotAvailable
        );
    }

    #[test]
    fn icmp_classification_uses_the_tcp_second_opinion() {
        assert_eq!(classify_icmp(true, None, false), CheckStatus::Pass);
        assert_eq!(
            classify_icmp(false, Some(true), false),
            CheckStatus::Warning
        );
        assert_eq!(
            classify_icmp(false, Some(false), false),
            CheckStatus::Failed
        );
        assert_eq!(classify_icmp(false, None, false), CheckStatus::Failed);
        assert_eq!(
            classify_icmp(false, Some(true), true),
            CheckStatus::NotAvailable
        );
    }

    #[test]
    fn tcp_classification_distinguishes_refused_from_timeout() {
        let base = TcpCheckOutcome {
            target: "example.com".to_string(),
            address: "192.0.2.1".parse().unwrap(),
            port: 443,
            connected: false,
            duration: Duration::from_millis(1),
            error: None,
            local_address: None,
            attempts: Vec::new(),
        };
        assert_eq!(
            classify_tcp(&TcpCheckOutcome {
                connected: true,
                ..base.clone()
            }),
            CheckStatus::Pass
        );
        let refused = TcpCheckOutcome {
            error: Some("the address answered but refused the connection".to_string()),
            ..base.clone()
        };
        assert_eq!(classify_tcp(&refused), CheckStatus::Warning);
        let timeout = TcpCheckOutcome {
            error: Some("no answer before the timeout".to_string()),
            ..base
        };
        assert_eq!(classify_tcp(&timeout), CheckStatus::Failed);
    }

    #[test]
    fn dns_classification_uses_real_records() {
        let resolver = Resolver::new(Vec::new(), Duration::from_millis(100), 0);
        let outcome = resolver.query("example.com", QueryType::A).unwrap();
        assert_eq!(outcome.failure, Some(DnsFailure::NoResolver));
        assert_eq!(classify_dns(&outcome), CheckStatus::Failed);
    }

    #[test]
    fn check_status_names_are_stable() {
        assert_eq!(CheckStatus::Pass.as_str(), "pass");
        assert_eq!(CheckStatus::Warning.as_str(), "warning");
        assert_eq!(CheckStatus::Failed.as_str(), "failed");
        assert_eq!(CheckStatus::NotAvailable.as_str(), "not-available");
        assert!(CheckStatus::Failed.is_failure());
        assert!(!CheckStatus::Warning.is_failure());
    }

    #[test]
    fn local_diagnostics_produce_a_complete_report() {
        let options = DiagnosticOptions {
            skip_remote: true,
            ..DiagnosticOptions::new("example.com")
        };
        let report = run(&options);
        assert_eq!(report.checks.len(), 5);
        assert!(report.checks.iter().all(|check| !check.name.is_empty()));
        assert!(report.checks.iter().all(|check| !check.summary.is_empty()));
        assert!(!report.notes.is_empty());
        assert!(
            report.overall != CheckStatus::NotAvailable,
            "local checks must run: {:?}",
            report.overall
        );
        assert!(!report.summary().is_empty());
        let ids: Vec<&str> = report
            .checks
            .iter()
            .map(|check| check.id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec![
                "interfaces",
                "link",
                "ipv4-config",
                "default-route",
                "dns-config"
            ]
        );
    }
}
