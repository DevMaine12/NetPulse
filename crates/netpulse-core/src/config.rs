//! Configuration file handling.
//!
//! NetPulse reads a TOML file on startup and lets command line flags override
//! it. The file never contains credentials, and NetPulse only writes it when the
//! user asks (`netpulse config --init`).
//!
//! Default locations:
//! * Linux and other Unix: `$XDG_CONFIG_HOME/netpulse/config.toml`, else
//!   `~/.config/netpulse/config.toml`.
//! * Windows: `%APPDATA%\netpulse\config.toml`.
//! * Any platform: the path in `NETPULSE_CONFIG` wins, which is useful for
//!   scripts and for the integration tests.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Preferred output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    /// Human readable text for a terminal.
    #[default]
    Text,
    /// Machine readable JSON on standard output.
    Json,
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text => formatter.write_str("text"),
            Self::Json => formatter.write_str("json"),
        }
    }
}

impl FromStr for OutputFormat {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unknown output format `{other}`; expected text or json"
            )),
        }
    }
}

/// When to use terminal colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ColorChoice {
    /// Colour when standard output is a terminal and NO_COLOR is not set.
    #[default]
    Auto,
    /// Always colour, even when redirected.
    Always,
    /// Never colour.
    Never,
}

impl fmt::Display for ColorChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => formatter.write_str("auto"),
            Self::Always => formatter.write_str("always"),
            Self::Never => formatter.write_str("never"),
        }
    }
}

impl FromStr for ColorChoice {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" | "yes" | "on" => Ok(Self::Always),
            "never" | "no" | "off" => Ok(Self::Never),
            other => Err(format!(
                "unknown colour choice `{other}`; expected auto, always or never"
            )),
        }
    }
}

/// Log verbosity. Logs go to standard error so JSON output stays clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// No logging at all.
    Off,
    /// Errors only.
    Error,
    /// Errors and warnings.
    #[default]
    Warn,
    /// Informational messages.
    Info,
    /// Debug detail, including OS error codes.
    Debug,
    /// Very verbose tracing.
    Trace,
}

impl LogLevel {
    /// Stable lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" | "silent" => Ok(Self::Off),
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => Err(format!(
                "unknown log level `{other}`; expected off, error, warn, info, debug or trace"
            )),
        }
    }
}

/// Output related preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralSettings {
    /// Default output format.
    pub output: OutputFormat,
    /// Colour preference.
    pub color: ColorChoice,
    /// Suppress informational text on standard error.
    pub quiet: bool,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            output: OutputFormat::Text,
            color: ColorChoice::Auto,
            quiet: false,
        }
    }
}

/// Default timeouts in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TimeoutSettings {
    /// Timeout for one ICMP probe.
    pub probe_ms: u64,
    /// Timeout for one DNS query.
    pub dns_ms: u64,
    /// Timeout for one TCP connection attempt.
    pub connect_ms: u64,
}

impl Default for TimeoutSettings {
    fn default() -> Self {
        Self {
            probe_ms: 1_000,
            dns_ms: 3_000,
            connect_ms: 3_000,
        }
    }
}

/// Ping defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PingSettings {
    /// Number of probes to send.
    pub count: u16,
    /// Delay between probes.
    pub interval_ms: u64,
    /// Maximum time to live for one probe.
    pub max_ttl: u8,
}

impl Default for PingSettings {
    fn default() -> Self {
        Self {
            count: 4,
            interval_ms: 250,
            max_ttl: 64,
        }
    }
}

/// Diagnostics defaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiagnosticsSettings {
    /// Connectivity target used by `netpulse diagnostics`.
    pub target: String,
    /// TCP port used for the endpoint reachability check.
    pub tcp_port: u16,
    /// Skip the checks that need a remote endpoint.
    pub skip_remote: bool,
}

impl Default for DiagnosticsSettings {
    fn default() -> Self {
        Self {
            target: "example.com".to_string(),
            tcp_port: 443,
            skip_remote: false,
        }
    }
}

/// Discovery defaults. The address limit is fixed by the safety rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoverySettings {
    /// Number of concurrent probe workers.
    pub concurrency: usize,
    /// Timeout for one probe.
    pub timeout_ms: u64,
    /// Resolve PTR names for hosts that answer.
    pub identify: bool,
}

impl Default for DiscoverySettings {
    fn default() -> Self {
        Self {
            concurrency: 16,
            timeout_ms: 800,
            identify: true,
        }
    }
}

/// Logging preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingSettings {
    /// Log level for standard error.
    pub level: LogLevel,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: LogLevel::Warn,
        }
    }
}

/// Terminal interface preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TuiSettings {
    /// Screen refresh interval.
    pub refresh_ms: u64,
}

impl Default for TuiSettings {
    fn default() -> Self {
        Self { refresh_ms: 1_000 }
    }
}

/// The complete NetPulse configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Output preferences.
    pub general: GeneralSettings,
    /// Timeouts.
    pub timeouts: TimeoutSettings,
    /// Ping defaults.
    pub ping: PingSettings,
    /// Diagnostics defaults.
    pub diagnostics: DiagnosticsSettings,
    /// Discovery defaults.
    pub discovery: DiscoverySettings,
    /// Logging preferences.
    pub logging: LoggingSettings,
    /// Terminal interface preferences.
    pub tui: TuiSettings,
}

impl Config {
    /// Checks every value against its supported range.
    ///
    /// The ranges are not cosmetic: a timeout below 50 ms produces meaningless
    /// measurements, and unbounded concurrency would turn discovery into a load
    /// test of the local network.
    pub fn validate(&self) -> Result<()> {
        let mut problems: Vec<String> = Vec::new();
        let check = |problems: &mut Vec<String>, name: &str, value: u64, low: u64, high: u64| {
            if value < low || value > high {
                problems.push(format!(
                    "{name} must be between {low} and {high} (found {value})"
                ));
            }
        };
        check(
            &mut problems,
            "timeouts.probe_ms",
            self.timeouts.probe_ms,
            50,
            60_000,
        );
        check(
            &mut problems,
            "timeouts.dns_ms",
            self.timeouts.dns_ms,
            100,
            60_000,
        );
        check(
            &mut problems,
            "timeouts.connect_ms",
            self.timeouts.connect_ms,
            100,
            120_000,
        );
        check(
            &mut problems,
            "ping.count",
            u64::from(self.ping.count),
            1,
            50,
        );
        check(
            &mut problems,
            "ping.interval_ms",
            self.ping.interval_ms,
            10,
            5_000,
        );
        check(
            &mut problems,
            "ping.max_ttl",
            u64::from(self.ping.max_ttl),
            1,
            64,
        );
        check(
            &mut problems,
            "discovery.concurrency",
            self.discovery.concurrency as u64,
            1,
            32,
        );
        check(
            &mut problems,
            "discovery.timeout_ms",
            self.discovery.timeout_ms,
            50,
            10_000,
        );
        check(
            &mut problems,
            "tui.refresh_ms",
            self.tui.refresh_ms,
            200,
            10_000,
        );
        if self.diagnostics.target.trim().is_empty() {
            problems.push("diagnostics.target must not be empty".to_string());
        }
        if self.diagnostics.target.contains(char::is_whitespace) {
            problems.push("diagnostics.target must not contain whitespace".to_string());
        }
        if self.diagnostics.tcp_port == 0 {
            problems.push("diagnostics.tcp_port must be between 1 and 65535".to_string());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(CoreError::Config {
                message: problems.join("; "),
            })
        }
    }

    /// Timeout for one ICMP probe.
    pub fn probe_timeout(&self) -> Duration {
        Duration::from_millis(self.timeouts.probe_ms)
    }

    /// Timeout for one DNS query.
    pub fn dns_timeout(&self) -> Duration {
        Duration::from_millis(self.timeouts.dns_ms)
    }

    /// Timeout for one TCP connection attempt.
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.timeouts.connect_ms)
    }

    /// Serializes the configuration as TOML.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|error| CoreError::Config {
            message: error.to_string(),
        })
    }

    /// Loads the configuration from the standard location.
    ///
    /// A missing file is not an error: it means "use the defaults". A file that
    /// exists but cannot be parsed is an error, because silently ignoring a
    /// broken configuration would hide the user's intent.
    pub fn load() -> Result<LoadedConfig> {
        Self::load_from(&config_path())
    }

    /// Loads the configuration from a specific path.
    pub fn load_from(path: &Path) -> Result<LoadedConfig> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let config: Config = toml::from_str(&text).map_err(|error| CoreError::Config {
                    message: format!("{}: {error}", path.display()),
                })?;
                config.validate()?;
                Ok(LoadedConfig {
                    config,
                    path: path.to_path_buf(),
                    existed: true,
                })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(LoadedConfig {
                config: Config::default(),
                path: path.to_path_buf(),
                existed: false,
            }),
            Err(error) => Err(CoreError::Config {
                message: format!("{}: {error}", path.display()),
            }),
        }
    }

    /// Writes the configuration to `path`, creating parent directories.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let text = self.to_toml()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|error| CoreError::Config {
                    message: format!("could not create {}: {error}", parent.display()),
                })?;
            }
        }
        fs::write(path, text).map_err(|error| CoreError::Config {
            message: format!("could not write {}: {error}", path.display()),
        })
    }
}

/// A configuration together with where it came from.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// The effective configuration.
    pub config: Config,
    /// The path that was checked.
    pub path: PathBuf,
    /// True when the file existed and was parsed.
    pub existed: bool,
}

/// Returns the configuration path NetPulse uses on this platform.
pub fn config_path() -> PathBuf {
    if let Some(override_path) = std::env::var_os("NETPULSE_CONFIG") {
        if !override_path.is_empty() {
            return PathBuf::from(override_path);
        }
    }
    #[cfg(windows)]
    {
        if let Some(app_data) = std::env::var_os("APPDATA") {
            return PathBuf::from(app_data).join("netpulse").join("config.toml");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Roaming")
                .join("netpulse")
                .join("config.toml");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("netpulse").join("config.toml");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("netpulse")
                .join("config.toml");
        }
    }
    PathBuf::from("netpulse-config.toml")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary_path(name: &str) -> PathBuf {
        let unique = format!(
            "netpulse-test-{}-{}-{}.toml",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default()
        );
        std::env::temp_dir().join(unique)
    }

    #[test]
    fn defaults_are_valid() {
        let config = Config::default();
        config.validate().unwrap();
        assert_eq!(config.ping.count, 4);
        assert_eq!(config.timeouts.dns_ms, 3_000);
        assert_eq!(config.general.output, OutputFormat::Text);
    }

    #[test]
    fn round_trips_through_toml() {
        let mut config = Config::default();
        config.ping.count = 7;
        config.timeouts.probe_ms = 900;
        config.general.color = ColorChoice::Never;
        config.general.output = OutputFormat::Json;
        let text = config.to_toml().unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed, config);
    }

    #[test]
    fn rejects_unknown_keys() {
        let text = "[general]\noutput = \"json\"\nunsupported = true\n";
        let error = toml::from_str::<Config>(text).unwrap_err();
        assert!(error.to_string().contains("unsupported"));
    }

    #[test]
    fn validation_catches_impossible_values() {
        let mut config = Config::default();
        config.timeouts.probe_ms = 5;
        config.discovery.concurrency = 128;
        config.ping.count = 0;
        let error = config.validate().unwrap_err();
        let message = error.to_string();
        assert!(message.contains("timeouts.probe_ms"));
        assert!(message.contains("discovery.concurrency"));
        assert!(message.contains("ping.count"));
    }

    #[test]
    fn parses_lower_case_names() {
        assert_eq!("JSON".parse::<OutputFormat>().unwrap(), OutputFormat::Json);
        assert_eq!("plain".parse::<OutputFormat>().unwrap(), OutputFormat::Text);
        assert_eq!(
            "always".parse::<ColorChoice>().unwrap(),
            ColorChoice::Always
        );
        assert_eq!("debug".parse::<LogLevel>().unwrap(), LogLevel::Debug);
        assert!("yaml".parse::<OutputFormat>().is_err());
        assert!("loud".parse::<LogLevel>().is_err());
    }

    #[test]
    fn missing_file_yields_defaults() {
        let path = temporary_path("missing");
        let loaded = Config::load_from(&path).unwrap();
        assert!(!loaded.existed);
        assert_eq!(loaded.config, Config::default());
        assert_eq!(loaded.path, path);
    }

    #[test]
    fn saves_and_loads() {
        let path = temporary_path("save");
        let mut config = Config::default();
        config.diagnostics.target = "192.168.1.1".to_string();
        config.save_to(&path).unwrap();
        let loaded = Config::load_from(&path).unwrap();
        assert!(loaded.existed);
        assert_eq!(loaded.config.diagnostics.target, "192.168.1.1");
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn broken_file_is_an_error() {
        let path = temporary_path("broken");
        fs::write(&path, "[ping\ncount =").unwrap();
        let error = Config::load_from(&path).unwrap_err();
        assert!(error.to_string().contains("configuration problem"));
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn out_of_range_file_is_rejected() {
        let path = temporary_path("range");
        fs::write(&path, "[ping]\ncount = 400\n").unwrap();
        let error = Config::load_from(&path).unwrap_err();
        assert!(error.to_string().contains("ping.count"));
        fs::remove_file(&path).unwrap();
    }
}
