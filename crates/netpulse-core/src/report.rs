//! JSON report structure.
//!
//! Every JSON document NetPulse prints uses one envelope:
//!
//! ```json
//! {
//!   "schema": "netpulse.report/2",
//!   "generated_at": "2026-12-14T12:00:00Z",
//!   "netpulse_version": "2.0.0",
//!   "host": { "hostname": "...", "os": "...", "os_version": "...", "arch": "...", "platform": "windows" },
//!   "command": "interfaces",
//!   "data": { }
//! }
//! ```
//!
//! Nothing in a report is secret: NetPulse never reads credentials, environment
//! variables or file contents beyond the configuration and the documented
//! system files.

use std::time::Duration;

use serde::Serialize;

use crate::time;
use crate::{JSON_SCHEMA, VERSION};

/// Host description shared by every report.
#[derive(Debug, Clone, Serialize)]
pub struct HostDescription {
    /// Host name.
    pub hostname: String,
    /// Operating system name.
    pub os: String,
    /// Operating system version or kernel release.
    pub os_version: String,
    /// CPU architecture.
    pub arch: String,
    /// Platform family used for the branch that produced the data.
    pub platform: &'static str,
}

/// The platform family this binary was built for.
pub fn platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(unix) {
        "unix"
    } else {
        "unknown"
    }
}

/// Reads the host description, falling back to "unknown" fields when the native
/// layer cannot report them. A failed read is visible in `data.notes` of the
/// command that needed it.
pub fn host_description() -> HostDescription {
    match netpulse_native::system_info() {
        Ok(info) => HostDescription {
            hostname: info.hostname,
            os: info.os_name,
            os_version: info.os_version,
            arch: info.arch,
            platform: platform(),
        },
        Err(_) => HostDescription {
            hostname: "unknown".to_string(),
            os: "unknown".to_string(),
            os_version: "unknown".to_string(),
            arch: "unknown".to_string(),
            platform: platform(),
        },
    }
}

/// Wrapper for every JSON document.
#[derive(Debug, Clone, Serialize)]
pub struct Envelope<T> {
    /// Schema identifier, stable across versions of this document.
    pub schema: &'static str,
    /// RFC 3339 timestamp of when the command produced the document.
    pub generated_at: String,
    /// Application version.
    pub netpulse_version: &'static str,
    /// Host information.
    pub host: HostDescription,
    /// Command that produced the document.
    pub command: String,
    /// Command specific payload.
    pub data: T,
}

impl<T> Envelope<T> {
    /// Builds an envelope with the current time.
    pub fn new(command: impl Into<String>, data: T) -> Self {
        Self {
            schema: JSON_SCHEMA,
            generated_at: time::now_rfc3339(),
            netpulse_version: VERSION,
            host: host_description(),
            command: command.into(),
            data,
        }
    }
}

/// Detail of a failed command in JSON mode.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorDetail {
    /// Human readable message.
    pub message: String,
    /// Stable error category.
    pub kind: &'static str,
    /// Process exit code.
    pub exit_code: i32,
}

/// Error document, printed to standard output when JSON was requested.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorReport {
    /// Schema identifier.
    pub schema: &'static str,
    /// RFC 3339 timestamp.
    pub generated_at: String,
    /// Application version.
    pub netpulse_version: &'static str,
    /// Host information.
    pub host: HostDescription,
    /// Command that failed.
    pub command: String,
    /// Error detail.
    pub error: ErrorDetail,
}

impl ErrorReport {
    /// Builds an error document.
    pub fn new(
        command: impl Into<String>,
        message: impl Into<String>,
        kind: &'static str,
        exit_code: i32,
    ) -> Self {
        Self {
            schema: JSON_SCHEMA,
            generated_at: time::now_rfc3339(),
            netpulse_version: VERSION,
            host: host_description(),
            command: command.into(),
            error: ErrorDetail {
                message: message.into(),
                kind,
                exit_code,
            },
        }
    }

    /// Serializes the document. Serialization of owned strings cannot fail in
    /// practice; a failure returns a minimal but valid document.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| {
            format!(
                "{{\"schema\":\"{JSON_SCHEMA}\",\"command\":\"error\",\"error\":{{\"message\":\"serialization failed\"}}}}"
            )
        })
    }
}

/// Duration as milliseconds with three decimals, or `null` when absent.
///
/// A missing measurement stays `null` in every report: it is never written as
/// zero.
pub fn millis(duration: Option<Duration>) -> Option<f64> {
    duration.map(|value| (value.as_secs_f64() * 1_000_000.0).round() / 1_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_has_a_stable_schema() {
        let envelope = Envelope::new("status", serde_json::json!({ "ok": true }));
        let json = serde_json::to_value(&envelope).unwrap();
        assert_eq!(json["schema"], JSON_SCHEMA);
        assert_eq!(json["command"], "status");
        assert_eq!(json["netpulse_version"], VERSION);
        assert!(json["generated_at"].as_str().unwrap().ends_with('Z'));
        assert!(json["host"]["platform"].as_str().is_some());
        assert_eq!(json["data"]["ok"], serde_json::Value::Bool(true));
    }

    #[test]
    fn error_documents_are_valid_json() {
        let report = ErrorReport::new("ping", "no route to host", "network", 1);
        let parsed: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
        assert_eq!(parsed["error"]["kind"], "network");
        assert_eq!(parsed["error"]["exit_code"], 1);
        assert_eq!(parsed["schema"], JSON_SCHEMA);
    }

    #[test]
    fn missing_durations_stay_null() {
        assert_eq!(millis(None), None);
        assert_eq!(millis(Some(Duration::from_millis(1_500))), Some(1_500.0));
        assert_eq!(millis(Some(Duration::from_micros(1_234))), Some(1.234));
    }

    #[test]
    fn platform_is_one_of_the_known_names() {
        let name = platform();
        assert!(matches!(
            name,
            "windows" | "linux" | "macos" | "unix" | "unknown"
        ));
    }
}
