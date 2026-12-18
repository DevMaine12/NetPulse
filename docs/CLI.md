# Command reference

```text
netpulse [GLOBAL OPTIONS] <COMMAND> [OPTIONS]
```

A bare `netpulse` prints the wordmark and the command list. Every command
accepts `--help`.

## Global options

| Option | Values | Effect |
| --- | --- | --- |
| `--format` | `text`, `json` | Output format. Overrides the configuration. |
| `--color` | `auto`, `always`, `never` | Colour policy. `auto` needs a terminal and no `NO_COLOR`. |
| `--no-color` | — | Same as `--color never`. |
| `--timeout` | milliseconds | Default timeout for ICMP, DNS and TCP probes. A command's own `--timeout-ms` takes priority. |
| `--log-level` | `off`, `error`, `warn`, `info`, `debug`, `trace` | Logging on standard error. |
| `-q`, `--quiet` | — | Suppress informational notes on standard error. |
| `-v`, `-vv` | — | `info` or `debug` logging. |

Global options are accepted before or after the command.

## Commands

### `netpulse status`

Local configuration snapshot: system identity, primary interface, default
gateway, resolvers and an interface count. Missing pieces are marked with the
reason. Exit code 3 only when nothing at all could be read.

### `netpulse interfaces [SELECTOR] [--all]`

Table of interfaces with index, name, type, link state, addresses, MTU and
speed. Without `--all` it hides interfaces that are down and have no address.

`SELECTOR` accepts an index, the OS name or the description. An ambiguous
selector is rejected instead of guessed.

### `netpulse dns <NAME> [--type a|aaaa|both] [--server IP]... [--reverse] [--port N]`

Sends a UDP query with NetPulse's own stub resolver and reports the server, the
response code, the round trip time, the answers and every attempt. `--type`
defaults to `both` (A and AAAA); `--port` defaults to 53. `--reverse` takes an
address and asks for its PTR record. `--server` may be repeated and replaces
the system resolver list.

A timeout is a measurement result, not proof that the name does not exist.

### `netpulse ping <TARGET> [-c N] [-i MS] [--ttl N] [--timeout-ms MS] [-6|--ipv6]`

Sends ICMP echo requests and reports each sample, packet loss and min/average/
max/stddev round trip time. Defaults: 4 requests, 250 ms interval, TTL 64. On
Windows it uses the IP Helper API (`IcmpSendEcho` for IPv4, `Icmp6SendEcho2` for
IPv6); on Linux it prefers an unprivileged datagram socket and falls back to a
raw socket. The method is printed.

No reply means no reply. It does not mean the host is offline.

### `netpulse tcp-check <TARGET> [-p PORT] [--timeout-ms MS] [-6|--ipv6]`

Opens one TCP connection and closes it. No application data is sent. The
default port is 443. A refusal proves that the address answered and the port is
closed; a timeout proves nothing about the host.

### `netpulse route <TARGET> [-m HOPS] [--probes N] [--timeout-ms MS] [-6|--ipv6]`

Traces the path with increasing TTL values. Silent hops are shown as silent, not
as broken. Defaults: 30 hops, 1 probe per hop. On Windows it uses the IP Helper
API and needs no elevation. On Linux it needs a raw socket (`CAP_NET_RAW` or
root); the report says so when the platform refuses. `-q` is the global
`--quiet` flag, so the probes-per-hop option has no short form.

### `netpulse scan <CIDR> --yes [--port N] [--concurrency N] [--timeout-ms MS] [--no-identify]`

Probes one private IPv4 network. It refuses to start without `--yes`, and refuses
public address space, more than 256 probeable addresses and concurrency outside
1..=32. Defaults: 16 workers, 800 ms per probe. `--port` adds one TCP test on
hosts that answer. Its result is `open`, `closed` (only when the host refused the
connection) or `unknown` (no definitive answer, for example a timeout). In JSON
the field is `tcp_state`; it is `null` when no port was requested.
`--no-identify` skips reverse names.

Only scan networks that you own or have written permission to assess.

### `netpulse diagnostics [TARGET] [-p PORT] [--skip-remote] [--server IP]...`

Runs local checks (interfaces, primary link, IPv4 configuration, default
gateway, DNS configuration) and, unless `--skip-remote` is given, gateway
reachability, DNS resolution and endpoint ICMP plus TCP. Each check has a
status (`pass`, `warning`, `failed`, `not-available`), the measured facts and a
suggestion when one exists. By default the target and port come from the
configuration (`example.com` and `443`).

Exit code 0 when no check failed, 1 when a check failed, 3 when no check could
run.

### `netpulse report [-o FILE] [--target NAME] [--skip-remote]`

The consolidated report: the configuration path and its source, system,
interfaces, routes, resolvers, diagnostics and notes. Without `-o` it goes to
standard output. With `-o`, the file is written and a note goes to standard
error. The exit code follows the overall diagnostics result: 0 when no check
failed, 1 when a check failed, 3 when no check could run.

### `netpulse config [--path] [--init [--force]]`

Without flags it prints the configuration path, its source and the effective
configuration as TOML. `--path` prints the file path and exits. `--init` writes
the default file, refusing to replace an existing file unless `--force` is also
given.

### `netpulse tui`

Interactive view with five tabs: Overview, Interfaces, Routes, DNS, Diagnostics.
Keys:

| Key | Action |
| --- | --- |
| `1`..`5`, `Tab`, `Shift+Tab` | Switch tab. |
| `↑`, `↓`, `j`, `k` | Scroll one line. |
| `PgUp`, `PgDn` | Scroll ten lines. |
| `Home` | Go to the top. |
| `r` | Refresh local state and restart the remote checks. |
| `q`, `Esc`, `Ctrl+C` | Leave and restore the terminal. |

The TUI needs an interactive terminal; without one it exits with code 3. It
always draws to the terminal, so `--format json` does not apply to it. DNS and
diagnostics run on worker threads and never block the keyboard.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command ran and the result is positive. |
| 1 | The command ran and the result is negative (unreachable, failed check). |
| 2 | Usage error or a refused request (authorisation, scope, invalid input). |
| 3 | The platform does not offer a needed facility. |
| 4 | Internal error (I/O, native layer). |

## JSON output

Every JSON document is one envelope:

```json
{
  "schema": "netpulse.report/2",
  "generated_at": "2026-12-15T12:00:00Z",
  "netpulse_version": "2.0.0",
  "host": {
    "hostname": "workstation",
    "os": "Windows 11",
    "os_version": "10.0.26200",
    "arch": "x86_64",
    "platform": "windows"
  },
  "command": "ping",
  "data": {}
}
```

`data` depends on the command. A missing measurement is `null`, never zero.
Errors use the same envelope shape without `data`. In JSON mode an error
document is printed to standard output; in text mode the error and any hint go
to standard error:

```json
{
  "schema": "netpulse.report/2",
  "generated_at": "...",
  "netpulse_version": "2.0.0",
  "host": { "...": "..." },
  "command": "scan",
  "error": { "message": "...", "kind": "discovery-refused", "exit_code": 2 }
}
```

The schema name changes only when an existing key changes meaning or type. New
keys may be added inside `data` without a schema change.

## Configuration

Path:

* Windows: `%APPDATA%\netpulse\config.toml`
* Linux: `$XDG_CONFIG_HOME/netpulse/config.toml` or `~/.config/netpulse/config.toml`
* Any platform: `NETPULSE_CONFIG` overrides the path.

A missing file means "use the defaults". A file that cannot be parsed or has an
out-of-range value is an error (exit code 2) instead of being ignored.

```toml
[general]
output = "text"   # text | json
color = "auto"    # auto | always | never
quiet = false

[timeouts]
probe_ms = 1000
dns_ms = 3000
connect_ms = 3000

[ping]
count = 4
interval_ms = 250
max_ttl = 64

[diagnostics]
target = "example.com"
tcp_port = 443
skip_remote = false

[discovery]
concurrency = 16
timeout_ms = 800
identify = true

[logging]
level = "warn"

[tui]
refresh_ms = 1000
```

Unknown keys are rejected, so a typo cannot silently change the behaviour.
