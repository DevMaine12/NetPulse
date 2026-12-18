//! Integration tests for the `netpulse` binary.
//!
//! Every test starts the real executable and reads its real standard output and
//! exit code. The tests avoid the network where possible: the commands that send
//! probes are exercised only in their refusal and validation paths, plus the
//! local-only report. No test scans a network or contacts a remote host.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A temporary path in the system temp directory.
fn temp_path(name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "netpulse-cli-test-{}-{unique}-{counter}-{name}",
        std::process::id()
    ))
}

/// Starts the binary with a configuration path that does not exist, so a
/// developer's own configuration cannot change the result.
fn netpulse() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_netpulse"));
    command
        .env("NETPULSE_CONFIG", temp_path("missing-config.toml"))
        .env("NO_COLOR", "1");
    command
}

fn run(args: &[&str]) -> Output {
    netpulse()
        .args(args)
        .output()
        .expect("the netpulse binary starts")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn success(output: &Output) -> bool {
    output.status.success()
}

fn failure_message(output: &Output) -> String {
    format!(
        "exit: {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        stdout(output),
        stderr(output)
    )
}

fn json(output: &Output) -> Value {
    serde_json::from_str(&stdout(output)).expect("standard output is a JSON document")
}

fn assert_envelope(document: &Value, command: &str) {
    assert_eq!(document["schema"], "netpulse.report/2");
    assert_eq!(document["command"], command);
    assert_eq!(document["netpulse_version"], env!("CARGO_PKG_VERSION"));
    assert!(
        document["generated_at"]
            .as_str()
            .is_some_and(|text| text.ends_with('Z'))
    );
    assert!(
        document["host"]["hostname"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert!(document["data"].is_object());
}

#[test]
fn help_lists_every_supported_command() {
    let output = run(&["--help"]);
    assert!(success(&output), "{}", failure_message(&output));
    let text = stdout(&output);
    for command in [
        "status",
        "interfaces",
        "dns",
        "ping",
        "tcp-check",
        "route",
        "scan",
        "diagnostics",
        "report",
        "config",
        "tui",
    ] {
        assert!(
            text.contains(command),
            "help does not mention `{command}`:\n{text}"
        );
    }
}

#[test]
fn version_matches_the_package() {
    let output = run(&["--version"]);
    assert!(success(&output), "{}", failure_message(&output));
    assert_eq!(
        stdout(&output).trim(),
        format!("netpulse {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn invalid_output_format_is_a_usage_error() {
    let output = run(&["--format", "yaml", "status"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        failure_message(&output)
    );
    assert!(stderr(&output).to_lowercase().contains("invalid value"));
}

#[test]
fn status_json_is_a_valid_envelope_with_measured_fields() {
    let output = run(&["--format", "json", "status"]);
    assert!(success(&output), "{}", failure_message(&output));
    let document = json(&output);
    assert_envelope(&document, "status");
    let data = &document["data"];
    assert!(
        data["collected_at"]
            .as_str()
            .is_some_and(|text| text.ends_with('Z'))
    );
    assert!(data["interfaces"].is_array());
    assert!(data["interface_total"].is_number());
    assert!(
        data["system"]["hostname"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    assert!(data["warnings"].is_array());
    for interface in data["interfaces"]
        .as_array()
        .expect("interfaces is an array")
    {
        assert!(interface["index"].is_number());
        assert!(interface["name"].is_string());
        assert!(interface["link_state"].is_string());
        assert!(interface["addresses"].is_array());
    }
}

#[test]
fn interfaces_json_has_only_measured_values() {
    let output = run(&["--format", "json", "interfaces"]);
    assert!(success(&output), "{}", failure_message(&output));
    let document = json(&output);
    assert_envelope(&document, "interfaces");
    let data = &document["data"];
    assert!(data["total"].is_number());
    assert!(data["truncated"].is_boolean());
    let interfaces = data["interfaces"]
        .as_array()
        .expect("interfaces is an array");
    for interface in interfaces {
        if let Some(mac) = interface["mac"].as_str() {
            assert_eq!(mac.split(':').count(), 6, "unexpected MAC format: {mac}");
        }
        if let Some(speed) = interface["speed_bps"].as_u64() {
            assert!(speed > 0, "a missing speed must be null, not zero");
        }
    }
}

#[test]
fn config_path_honours_the_environment_override() {
    let path = temp_path("config.toml");
    let output = netpulse()
        .env("NETPULSE_CONFIG", &path)
        .args(["config", "--path"])
        .output()
        .expect("the netpulse binary starts");
    assert!(success(&output), "{}", failure_message(&output));
    let printed = stdout(&output);
    assert_eq!(Path::new(printed.trim()), path.as_path());
    assert!(!path.exists(), "printing the path must not create the file");
}

#[test]
fn config_init_writes_a_valid_file_and_refuses_to_overwrite_it() {
    let path = temp_path("config.toml");
    let first = netpulse()
        .env("NETPULSE_CONFIG", &path)
        .args(["config", "--init"])
        .output()
        .expect("the netpulse binary starts");
    assert!(success(&first), "{}", failure_message(&first));
    let text = std::fs::read_to_string(&path).expect("the configuration file exists");
    assert!(text.contains("[general]"));
    assert!(text.contains("[timeouts]"));

    let second = netpulse()
        .env("NETPULSE_CONFIG", &path)
        .args(["config", "--init"])
        .output()
        .expect("the netpulse binary starts");
    assert_eq!(
        second.status.code(),
        Some(2),
        "{}",
        failure_message(&second)
    );
    assert!(stderr(&second).contains("already exists"));

    std::fs::remove_file(&path).expect("the temporary configuration can be removed");
}

#[test]
fn scan_without_authorization_is_refused_before_any_probe() {
    let output = run(&["--format", "json", "scan", "192.168.1.0/24"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        failure_message(&output)
    );
    let document = json(&output);
    assert_eq!(document["schema"], "netpulse.report/2");
    assert_eq!(document["command"], "scan");
    assert_eq!(document["error"]["kind"], "discovery-refused");
    assert_eq!(document["error"]["exit_code"], 2);
}

#[test]
fn scan_of_public_address_space_is_refused_even_with_the_flag() {
    let output = run(&["--format", "json", "scan", "8.8.8.0/24", "--yes"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        failure_message(&output)
    );
    let document = json(&output);
    assert_eq!(document["error"]["kind"], "discovery-refused");
}

#[test]
fn an_invalid_dns_name_is_rejected_without_a_query() {
    let output = run(&["--format", "json", "dns", "not a valid name"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        failure_message(&output)
    );
    let document = json(&output);
    assert_eq!(document["error"]["kind"], "dns-name");
}

#[test]
fn report_without_remote_checks_is_valid_json() {
    let path = temp_path("report.json");
    let output = netpulse()
        .args([
            "--format",
            "json",
            "report",
            "--skip-remote",
            "--output",
            &path.to_string_lossy(),
        ])
        .output()
        .expect("the netpulse binary starts");
    // The report is written even when a local check fails (for example, on a
    // host with no configured DNS server). The exit code must match the overall
    // diagnostics result inside the report.
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "the report file exists: {error}\n{}",
            failure_message(&output)
        )
    });
    let document: Value = serde_json::from_str(&text).expect("the report file is JSON");
    assert_envelope(&document, "report");
    assert!(document["data"]["diagnostics"]["checks"].is_array());
    assert!(document["data"]["notes"].is_array());
    let expected = match document["data"]["diagnostics"]["overall"].as_str() {
        Some("pass") | Some("warning") => Some(0),
        Some("failed") => Some(1),
        Some("not-available") => Some(3),
        other => panic!("unexpected overall diagnostics status: {other:?}"),
    };
    assert_eq!(
        output.status.code(),
        expected,
        "{}",
        failure_message(&output)
    );
    std::fs::remove_file(&path).expect("the temporary report can be removed");
}
