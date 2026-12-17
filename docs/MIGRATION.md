# Migration note

## What was in the workspace

This repository started from an empty project folder. No earlier Python source,
tests, configuration or notes were available, so there was nothing to port or
compare against.

Therefore:

* no Python code was read, copied or migrated,
* no legacy behaviour is claimed to be preserved,
* this document records the mapping that a future migration should follow, and
  the rules that any imported behaviour must respect.

Nothing in this repository pretends that a migration happened.

## What was built instead

NetPulse 2.0 is a new implementation with the same purpose: inspect the local
network configuration and measure reachability with real operating-system data.
The design decisions that replace the usual Python approach are:

| Python pattern | NetPulse 2.0 |
| --- | --- |
| `subprocess` calls to `ipconfig`, `ip`, `ping`, `traceroute` | Native C++20 calls (`GetAdaptersAddresses`, `getifaddrs`) and native socket/ICMP APIs. No shell, no text scraping of tool output. |
| `socket.gethostbyname` | A timed UDP stub resolver that reports the server and the response code. |
| `argparse` | clap 4 with a typed grammar, `--help` for every command and exit code 2 for usage errors. |
| `print` / `rich` tables | A small theme module with terminal-width tables, optional colour and plain text when redirected. |
| `json.dumps` with ad-hoc keys | One versioned envelope: `netpulse.report/2`. |
| `ping3` or raw sockets | Windows `IcmpSendEcho`; Linux ICMP datagram sockets with a raw fallback. The method is reported. |
| `requests` for reachability | A TCP handshake test that sends no application data. |
| `nmap`/`scapy` style scanning | Bounded, authorised, private-only ICMP discovery with a hard limit of 256 probeable addresses. |

## Rules for imported behaviour

If the original Python code is recovered, port a feature only when it can
follow these rules:

1. No fabricated data. A value comes from the OS or from a probe that was sent.
2. A missing measurement is `null`/`—`, never zero or a placeholder host name.
3. A failed probe does not become a verdict. The command states what was
   measured and what it cannot conclude.
4. Scanning requires an explicit CIDR, private address space, the `--yes`
   confirmation and the 256-address limit. No stealth, spoofing or port sweep.
5. JSON output uses the existing envelope and schema. Do not add a second
   format.
6. A new platform branch is compiled and tested before it is documented as
   supported.

## Suggested migration checklist

- [ ] Locate and archive the Python source (`git archive` or a tagged branch).
- [ ] List every command and option it offers.
- [ ] For each command, decide: keep, replace, or drop.
- [ ] Add the command to `crates/netpulse-cli/src/cli.rs`.
- [ ] Implement measurement logic in `netpulse-core`, with unit tests.
- [ ] Add an integration test in `crates/netpulse-cli/tests/cli.rs`.
- [ ] Document the command in `docs/CLI.md`.
- [ ] Add the command to the README table and the bare `netpulse` banner.
- [ ] Run `cargo fmt --check`, `cargo clippy --workspace --all-targets`, and
      `cargo test --workspace`.
- [ ] State clearly which parts of the old behaviour changed.
