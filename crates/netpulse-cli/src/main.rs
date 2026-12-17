//! NetPulse 2.0 command line entry point.
//!
//! Responsibilities:
//! * load the configuration and merge it with the command line flags,
//! * initialise logging on standard error (never on standard output),
//! * dispatch one command and translate its result into an exit code,
//! * print a valid JSON error document when JSON output was requested.
//!
//! Exit codes are stable:
//! * 0: the command ran and its result is positive,
//! * 1: the command ran and its result is negative (unreachable, failed check),
//! * 2: usage error or a refused discovery request,
//! * 3: the platform does not offer the needed facility,
//! * 4: internal error.

mod cli;
mod commands;
mod theme;
mod tui;

use std::io::IsTerminal;
use std::process::ExitCode;

use clap::Parser;

use netpulse_core::config::{ColorChoice, Config, LoadedConfig, LogLevel, OutputFormat};
use netpulse_core::error::CoreError;
use netpulse_core::report::ErrorReport;

use crate::cli::{Cli, Command};
use crate::commands::Context;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let command_name = cli
        .command
        .as_ref()
        .map(Command::name)
        .unwrap_or("netpulse");
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err((error, format)) => {
            print_error(&error, command_name, format);
            ExitCode::from(exit_code(&error))
        }
    }
}

fn run(cli: Cli) -> Result<u8, (CoreError, OutputFormat)> {
    let format = cli
        .format
        .map(OutputFormat::from)
        .unwrap_or(OutputFormat::Text);

    let loaded: LoadedConfig = match Config::load() {
        Ok(loaded) => loaded,
        Err(error) => return Err((error, format)),
    };
    let config = loaded.config;
    let format = cli
        .format
        .map(OutputFormat::from)
        .unwrap_or(config.general.output);

    let color_choice = if cli.no_color {
        ColorChoice::Never
    } else if let Some(choice) = cli.color {
        ColorChoice::from(choice)
    } else {
        config.general.color
    };
    let color = match color_choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => {
            std::env::var_os("NO_COLOR").is_none()
                && std::io::stdout().is_terminal()
                && format == OutputFormat::Text
        }
    };

    let level = if let Some(level) = cli.log_level {
        LogLevel::from(level)
    } else if cli.verbose >= 2 {
        LogLevel::Debug
    } else if cli.verbose == 1 {
        LogLevel::Info
    } else {
        config.logging.level
    };
    init_logging(level);

    let context = Context {
        format,
        theme: theme::Theme::new(color),
        config,
        config_path: loaded.path,
        config_existed: loaded.existed,
        timeout: cli.timeout.map(std::time::Duration::from_millis),
        quiet: cli.quiet,
    };

    let Some(command) = cli.command else {
        print_banner(&context);
        return Ok(0);
    };

    let result = match command {
        Command::Status => commands::status::run(&context),
        Command::Interfaces { selector, all } => {
            commands::interfaces::run(&context, selector.as_deref(), all)
        }
        Command::Dns {
            name,
            record,
            server,
            reverse,
            port,
        } => commands::dns::run(&context, &name, record, &server, reverse, port),
        Command::Ping {
            target,
            count,
            interval_ms,
            ttl,
            timeout_ms,
            ipv6,
        } => commands::ping::run(
            &context,
            &target,
            count,
            std::time::Duration::from_millis(interval_ms),
            ttl,
            timeout_ms.map(std::time::Duration::from_millis),
            ipv6,
        ),
        Command::TcpCheck {
            target,
            port,
            timeout_ms,
            ipv6,
        } => commands::tcp::run(
            &context,
            &target,
            port,
            timeout_ms.map(std::time::Duration::from_millis),
            ipv6,
        ),
        Command::Route {
            target,
            max_hops,
            probes,
            timeout_ms,
            ipv6,
        } => commands::route::run(
            &context,
            &target,
            max_hops,
            probes,
            timeout_ms.map(std::time::Duration::from_millis),
            ipv6,
        ),
        Command::Scan {
            network,
            yes,
            port,
            concurrency,
            timeout_ms,
            no_identify,
        } => commands::scan::run(
            &context,
            &network,
            yes,
            port,
            concurrency,
            std::time::Duration::from_millis(timeout_ms),
            !no_identify,
        ),
        Command::Diagnostics {
            target,
            port,
            skip_remote,
            server,
        } => commands::diagnostics::run(&context, target.as_deref(), port, skip_remote, &server),
        Command::Report {
            output,
            target,
            skip_remote,
        } => commands::report::run(&context, output.as_deref(), target.as_deref(), skip_remote),
        Command::Config { path, init, force } => {
            commands::config_cmd::run(&context, path, init, force)
        }
        Command::Tui => commands::tui::run(&context),
    }
    .map_err(|error| (error, format))?;
    Ok(result)
}

fn print_banner(context: &Context) {
    println!("{}", theme::banner(&context.theme));
    let theme = &context.theme;
    println!("{}", theme.heading("commands"));
    let rows = vec![
        vec![
            "status".to_string(),
            "local configuration snapshot".to_string(),
        ],
        vec![
            "interfaces".to_string(),
            "interface table and addresses".to_string(),
        ],
        vec!["dns <name>".to_string(), "timed DNS lookup".to_string()],
        vec![
            "ping <target>".to_string(),
            "ICMP latency and loss".to_string(),
        ],
        vec![
            "tcp-check <target>".to_string(),
            "TCP handshake test".to_string(),
        ],
        vec!["route <target>".to_string(), "route path trace".to_string()],
        vec![
            "scan <cidr> --yes".to_string(),
            "authorised local discovery".to_string(),
        ],
        vec![
            "diagnostics".to_string(),
            "combined checks with verdicts".to_string(),
        ],
        vec!["report".to_string(), "consolidated report".to_string()],
        vec!["tui".to_string(), "live terminal interface".to_string()],
        vec!["config".to_string(), "effective configuration".to_string()],
    ];
    println!(
        "{}",
        theme.table(
            &["command", "purpose"],
            &rows,
            &[theme::Align::Left, theme::Align::Left]
        )
    );
    println!();
    println!(
        "{}",
        theme.dim("Run `netpulse <command> --help` for the options of one command.")
    );
}

fn init_logging(level: LogLevel) {
    let filter = match level {
        LogLevel::Off => return,
        LogLevel::Error => tracing::Level::ERROR,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Trace => tracing::Level::TRACE,
    };
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .compact();
    if subscriber.try_init().is_ok() {
        tracing::debug!(level = level.as_str(), "logging initialised");
    }
}

fn exit_code(error: &CoreError) -> u8 {
    if error.is_unavailable() {
        return 3;
    }
    match error {
        CoreError::DiscoveryRefused(_) => 2,
        CoreError::Config { .. }
        | CoreError::DnsName { .. }
        | CoreError::Network { .. }
        | CoreError::Other(_) => 2,
        CoreError::Permission(_) | CoreError::Unavailable(_) => 3,
        CoreError::Resolution { .. } => 1,
        CoreError::Io(_) => 4,
        CoreError::Native(_) => 4,
    }
}

fn error_kind(error: &CoreError) -> &'static str {
    match error {
        CoreError::Native(_) => "native",
        CoreError::Network { .. } => "network",
        CoreError::DnsName { .. } => "dns-name",
        CoreError::Resolution { .. } => "resolution",
        CoreError::Config { .. } => "config",
        CoreError::DiscoveryRefused(_) => "discovery-refused",
        CoreError::Unavailable(_) => "unavailable",
        CoreError::Permission(_) => "permission",
        CoreError::Io(_) => "io",
        CoreError::Other(_) => "usage",
    }
}

fn print_error(error: &CoreError, command: &str, format: OutputFormat) {
    let code = i32::from(exit_code(error));
    let message = error.to_string();
    if format == OutputFormat::Json {
        let report = ErrorReport::new(command, message, error_kind(error), code);
        println!("{}", report.to_json());
    } else {
        eprintln!("error: {message}");
        if let Some(hint) = hint(error) {
            eprintln!("hint: {hint}");
        }
    }
}

fn hint(error: &CoreError) -> Option<&'static str> {
    match error {
        CoreError::DiscoveryRefused(_) => Some(
            "Only scan networks that you own or have written permission to assess. Scope is checked before any packet is sent.",
        ),
        CoreError::Permission(_) => Some(
            "Run the command with the capability it needs, or use a facility the platform offers without elevation.",
        ),
        CoreError::Unavailable(_) => Some(
            "The platform does not offer this facility. The report states which one is missing.",
        ),
        CoreError::Config { .. } => {
            Some("Check the configuration file or run `netpulse config --path`.")
        }
        CoreError::Resolution { .. } => {
            Some("Check the spelling, or pass an IP address instead of a name.")
        }
        CoreError::Network { .. } => Some("Use IPv4 CIDR notation such as 192.168.1.0/24."),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(exit_code(&CoreError::Other("x".into())), 2);
        assert_eq!(exit_code(&CoreError::DiscoveryRefused("x".into())), 2);
        assert_eq!(exit_code(&CoreError::Unavailable("x".into())), 3);
        assert_eq!(exit_code(&CoreError::Permission("x".into())), 3);
        assert_eq!(
            exit_code(&CoreError::Resolution {
                host: "x".into(),
                message: "y".into()
            }),
            1
        );
        assert_eq!(
            exit_code(&CoreError::Config {
                message: "x".into()
            }),
            2
        );
    }

    #[test]
    fn error_kinds_have_stable_names() {
        assert_eq!(
            error_kind(&CoreError::DiscoveryRefused("x".into())),
            "discovery-refused"
        );
        assert_eq!(error_kind(&CoreError::Other("x".into())), "usage");
    }
}
