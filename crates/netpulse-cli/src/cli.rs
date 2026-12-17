//! Command line grammar.
//!
//! Every flag has a long form. Global flags are accepted before or after the
//! subcommand. Invalid values are rejected by clap, which exits with code 2 and
//! prints usage, so a script can distinguish a usage error from a measurement.

use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use netpulse_core::config::{ColorChoice, LogLevel, OutputFormat};

/// Network diagnostics and engineering toolkit.
#[derive(Debug, Parser)]
#[command(
    name = "netpulse",
    version,
    about = "Network diagnostics for engineers",
    long_about = "NetPulse inspects local configuration, resolves DNS, measures ICMP and TCP reachability, \
                  traces routes and runs authorised local discovery. Every value comes from the operating \
                  system or from a probe that was actually sent.",
    propagate_version = true,
    disable_help_subcommand = true,
    max_term_width = 100
)]
pub struct Cli {
    /// Output format.
    #[arg(long, global = true, value_name = "FORMAT", value_enum)]
    pub format: Option<FormatArg>,
    /// When to use colour.
    #[arg(long, global = true, value_name = "WHEN", value_enum)]
    pub color: Option<ColorArg>,
    /// Disable colour (same as --color never).
    #[arg(long, global = true, conflicts_with = "color")]
    pub no_color: bool,
    /// Default probe timeout in milliseconds.
    #[arg(long, global = true, value_name = "MS")]
    pub timeout: Option<u64>,
    /// Log level for standard error.
    #[arg(long, global = true, value_name = "LEVEL", value_enum)]
    pub log_level: Option<LogArg>,
    /// Suppress informational messages on standard error.
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Increase log verbosity (-v info, -vv debug).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Subcommand. With none, NetPulse prints its banner and command list.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Output format on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormatArg {
    /// Human readable text.
    Text,
    /// Machine readable JSON.
    Json,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Text => Self::Text,
            FormatArg::Json => Self::Json,
        }
    }
}

/// Colour policy on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorArg {
    /// Colour when standard output is a terminal.
    Auto,
    /// Always colour.
    Always,
    /// Never colour.
    Never,
}

impl From<ColorArg> for ColorChoice {
    fn from(value: ColorArg) -> Self {
        match value {
            ColorArg::Auto => Self::Auto,
            ColorArg::Always => Self::Always,
            ColorArg::Never => Self::Never,
        }
    }
}

/// Log level on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogArg {
    /// No logging.
    Off,
    /// Errors only.
    Error,
    /// Errors and warnings.
    Warn,
    /// Informational messages.
    Info,
    /// Debug detail.
    Debug,
    /// Very verbose tracing.
    Trace,
}

impl From<LogArg> for LogLevel {
    fn from(value: LogArg) -> Self {
        match value {
            LogArg::Off => Self::Off,
            LogArg::Error => Self::Error,
            LogArg::Warn => Self::Warn,
            LogArg::Info => Self::Info,
            LogArg::Debug => Self::Debug,
            LogArg::Trace => Self::Trace,
        }
    }
}

/// Record type requested by `netpulse dns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DnsTypeArg {
    /// IPv4 address records.
    A,
    /// IPv6 address records.
    Aaaa,
    /// Both A and AAAA.
    Both,
}

/// The supported subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Local network configuration snapshot: interfaces, gateway and resolvers.
    Status,

    /// Interface table with addresses, link state, MTU, speed and MAC address.
    Interfaces {
        /// Interface index, OS name or description. Without it, all operational
        /// interfaces are listed.
        selector: Option<String>,
        /// Include interfaces that are down or have no address.
        #[arg(long)]
        all: bool,
    },

    /// Resolve a name (or an address with --reverse) with timing and record data.
    Dns {
        /// Name to resolve, or address with --reverse.
        name: String,
        /// Record type to request.
        #[arg(long = "type", value_enum, default_value_t = DnsTypeArg::Both)]
        record: DnsTypeArg,
        /// Resolver address. May be repeated; overrides the system resolvers.
        #[arg(long = "server", value_name = "IP")]
        server: Vec<IpAddr>,
        /// Query the PTR record of an address.
        #[arg(long)]
        reverse: bool,
        /// Resolver UDP port.
        #[arg(long, default_value_t = 53, value_name = "PORT")]
        port: u16,
    },

    /// Send ICMP echo requests and report latency and loss.
    Ping {
        /// Host name or address.
        target: String,
        /// Number of echo requests.
        #[arg(short = 'c', long, default_value_t = 4)]
        count: u16,
        /// Delay between requests in milliseconds.
        #[arg(short = 'i', long, default_value_t = 250, value_name = "MS")]
        interval_ms: u64,
        /// Time to live for every request.
        #[arg(long, default_value_t = 64)]
        ttl: u8,
        /// Timeout for one request in milliseconds.
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
        /// Prefer an IPv6 address when the name has both families.
        #[arg(short = '6', long)]
        ipv6: bool,
    },

    /// Open and close a TCP connection, without sending application data.
    #[command(name = "tcp-check")]
    TcpCheck {
        /// Host name or address.
        target: String,
        /// Destination port.
        #[arg(short = 'p', long, default_value_t = 443)]
        port: u16,
        /// Connection timeout in milliseconds.
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
        /// Prefer an IPv6 address when the name has both families.
        #[arg(short = '6', long)]
        ipv6: bool,
    },

    /// Trace the route with increasing time to live values.
    Route {
        /// Host name or address.
        target: String,
        /// Maximum number of hops (1-64).
        #[arg(short = 'm', long, default_value_t = 30)]
        max_hops: u8,
        /// Probes per hop (1-3). The short form `-q` belongs to the global `--quiet` flag.
        #[arg(long, default_value_t = 1)]
        probes: u8,
        /// Timeout for one probe in milliseconds.
        #[arg(long, value_name = "MS")]
        timeout_ms: Option<u64>,
        /// Prefer an IPv6 address when the name has both families.
        #[arg(short = '6', long)]
        ipv6: bool,
    },

    /// Probe a private IPv4 network. Requires explicit authorisation.
    Scan {
        /// Network in CIDR form, at most 256 probeable addresses.
        network: String,
        /// Confirm that you own the network or have written permission.
        #[arg(long)]
        yes: bool,
        /// Also test one TCP port on hosts that answer ICMP.
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,
        /// Number of concurrent probe workers (1-32).
        #[arg(long, default_value_t = 16, value_name = "N")]
        concurrency: usize,
        /// Timeout for one probe in milliseconds.
        #[arg(long, default_value_t = 800, value_name = "MS")]
        timeout_ms: u64,
        /// Do not resolve reverse names for responsive hosts.
        #[arg(long)]
        no_identify: bool,
    },

    /// Run local and remote checks and classify the result.
    Diagnostics {
        /// Connectivity target (default from configuration).
        target: Option<String>,
        /// TCP port for the endpoint check.
        #[arg(short = 'p', long, value_name = "PORT")]
        port: Option<u16>,
        /// Skip checks that need a remote endpoint.
        #[arg(long)]
        skip_remote: bool,
        /// Resolver address for the DNS check. May be repeated.
        #[arg(long = "server", value_name = "IP")]
        server: Vec<IpAddr>,
    },

    /// Produce a consolidated report, optionally written to a file.
    Report {
        /// Write the report to this file instead of standard output.
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Connectivity target for the diagnostics section.
        #[arg(long)]
        target: Option<String>,
        /// Skip checks that need a remote endpoint.
        #[arg(long)]
        skip_remote: bool,
    },

    /// Show the effective configuration, its path, or write a default file.
    Config {
        /// Print the configuration file path and exit.
        #[arg(long)]
        path: bool,
        /// Write a default configuration file if none exists.
        #[arg(long)]
        init: bool,
        /// Overwrite an existing file with `--init`.
        #[arg(long, requires = "init")]
        force: bool,
    },

    /// Live terminal interface with status, interfaces, routes, DNS and diagnostics.
    Tui,
}

impl Command {
    /// Stable command name used in JSON documents and error reports.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Interfaces { .. } => "interfaces",
            Self::Dns { .. } => "dns",
            Self::Ping { .. } => "ping",
            Self::TcpCheck { .. } => "tcp-check",
            Self::Route { .. } => "route",
            Self::Scan { .. } => "scan",
            Self::Diagnostics { .. } => "diagnostics",
            Self::Report { .. } => "report",
            Self::Config { .. } => "config",
            Self::Tui => "tui",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("netpulse").chain(args.iter().copied()))
            .expect("valid arguments")
    }

    #[test]
    fn grammar_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn global_flags_work_before_and_after_the_subcommand() {
        let cli = parse(&["--format", "json", "status"]);
        assert_eq!(cli.format, Some(FormatArg::Json));
        let cli = parse(&["status", "--format", "json"]);
        assert_eq!(cli.format, Some(FormatArg::Json));
        assert_eq!(cli.command.unwrap().name(), "status");
    }

    #[test]
    fn scan_requires_an_explicit_flag_not_a_prompt() {
        let cli = parse(&["scan", "192.168.1.0/24", "--yes"]);
        match cli.command.unwrap() {
            Command::Scan { yes, network, .. } => {
                assert!(yes);
                assert_eq!(network, "192.168.1.0/24");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn route_probes_use_the_long_form_only() {
        let cli = parse(&["route", "example.com", "--probes", "2", "-q"]);
        assert!(cli.quiet);
        match cli.command.unwrap() {
            Command::Route { probes, .. } => assert_eq!(probes, 2),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn bare_invocation_has_no_command() {
        assert!(parse(&[]).command.is_none());
    }

    #[test]
    fn invalid_format_is_rejected() {
        assert!(Cli::try_parse_from(["netpulse", "--format", "yaml", "status"]).is_err());
    }
}
