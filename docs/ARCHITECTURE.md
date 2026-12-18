# Architecture

NetPulse is three layers with one direction of dependency:

```text
┌──────────────────────────────────────────────────────────────┐
│ netpulse-cli                                                 │
│ clap grammar · text theme · JSON envelopes · TUI · exit codes │
└───────────────────────────────┬──────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────┐
│ netpulse-core                                                │
│ status · DNS · ICMP · TCP · route trace · discovery · checks │
└───────────────────────────────┬──────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────┐
│ netpulse-native (safe Rust)  →  native/cpp (C++20, C ABI v1) │
│ interfaces · link state · routes · DNS servers · system info │
└──────────────────────────────────────────────────────────────┘
```

No crate reaches upward. The C++ library does not know that Rust exists.

## 1. Native layer (`native/cpp`)

C++20 is used for the operating-system calls that are clearer with native
headers than with hand-written FFI declarations:

* interface enumeration, addresses, prefix lengths and scope ids,
* link state, administrative state, carrier, MTU, speed and MAC address,
* the route table,
* the configured DNS servers,
* host and operating-system identification.

The public header `native/cpp/include/netpulse_native.h` is the complete
contract. It uses fixed-width integers, fixed-size character arrays and
caller-owned buffers. Consequences:

* no C++ runtime type crosses the boundary,
* the caller owns all memory,
* truncation is explicit (`count` and `total`),
* no exception can leave the library (exceptions and RTTI are disabled),
* the functions keep no mutable global state.

Every value has a documented "unknown" marker: `NP_TRI_UNKNOWN` for tri-state
booleans, zero for an unreported MTU or speed, `NP_PREFIX_UNKNOWN` for an
unreported prefix length, and empty strings for missing names. The native layer
never substitutes a guess.

## 2. Native wrapper (`crates/netpulse-native`)

This crate contains the only `unsafe` FFI code in the workspace. It:

* zero-initialises the fixed output structures (boxed for the three large
  lists) and sets their capacity,
* checks the ABI version before every call,
* reads fixed-size character fields with a bounded NUL scan and
  `String::from_utf8_lossy`, so a missing terminator cannot read past a field,
* converts native addresses to `std::net::IpAddr` and prefix lengths to
  `Option<u8>`,
* maps negative return codes to a typed `NativeError`,
* exposes safe values (`InterfaceSnapshot`, `Interface`, `Route`, `SystemInfo`,
  `MacAddress`).

The build script (`build.rs`) compiles the same CMake project that a developer
can build by hand. It searches for a C++20 compiler in this order: `CXX`, then
`clang++`/`clang`/`g++`/`c++` in `PATH`, then the LLVM-MinGW package installed by
WinGet on Windows. It does not skip the native layer silently.

## 3. Core (`crates/netpulse-core`)

| Module | Responsibility |
| --- | --- |
| `error` | One error type with enough context for an actionable message. |
| `time` | RFC 3339 timestamps without a calendar dependency. |
| `net` | Strict IPv4 CIDR parsing, private-scope detection, size limit. |
| `interfaces` | Selection and ordering rules over the native table. |
| `status` | Combines system, interfaces, routes and DNS with availability notes. |
| `dns` | DNS wire format and a timed UDP stub resolver. |
| `connectivity::ping` | ICMP echo over the Windows IP Helper API or Linux sockets. |
| `connectivity::tcp` | TCP handshake test; no application data. |
| `route` | Route path trace with increasing time to live. |
| `discovery` | Authorised, bounded, private IPv4 discovery. |
| `diagnostics` | The combined checks, each with a status and a suggestion. |
| `report` | JSON envelope, host description and error document. |
| `config` | TOML settings, validation and path resolution. |

### Measurement rules

1. A value is either measured, or explicitly absent. Missing durations stay
   `null` in JSON and `—` in text; they never become zero.
2. A probe records its method (`ICMP datagram socket`, `Windows IcmpSendEcho`,
   `raw socket`), because the same result with a different method has a
   different meaning.
3. A missing ICMP reply does not make a host offline. Diagnostics combine ICMP
   with a TCP attempt and classify the result as `warning` when TCP succeeds.
4. A TCP refusal is evidence that the host answered. It is classified as a
   warning, not a failure of reachability.
5. The DNS client reports which server answered, the response code and the
   round trip time. It does not present a cached or assumed value.
6. The optional TCP test in discovery reports `open`, `closed` or `unknown`.
   Only a refusal proves that a port is closed; a timeout stays `unknown`.

### DNS client

`dns/message.rs` builds one recursive query and parses the response, including
name compression and A, AAAA, PTR and CNAME records. `dns/mod.rs` sends it over
UDP, rejects datagrams whose transaction id does not match, times the exchange
with `Instant`, and moves to the next configured server after a failure. A name
error (NXDOMAIN) is a definitive answer and is not retried on another server.

### Discovery safety

`DiscoveryRequest::validate` enforces the rules regardless of the caller:

* explicit authorisation flag,
* the entire network inside RFC 1918, CGNAT, link-local or loopback space,
* at most 256 probeable addresses,
* concurrency between 1 and 32,
* probe timeout between 50 ms and 10 s,
* an optional single TCP port, used only against hosts that answer ICMP.

The worker pool probes with a bounded queue and a short delay per worker. No
stealth technique, spoofing or port sweep exists in the code.

## 4. Command line (`crates/netpulse-cli`)

* `cli.rs` is the grammar. Clap rejects bad input with exit code 2.
* `theme.rs` renders colour, headings, wrapping and width-aware tables. With
  colour disabled it emits no escape sequence at all.
* `commands/mod.rs` holds the shared context: output format, theme, effective
  configuration, timeouts and JSON emission.
* `main.rs` resolves flags over configuration, initialises logging on standard
  error, dispatches one command and maps errors to exit codes.
* `tui/` runs the interactive view. Local state is re-read from the OS on each
  refresh; DNS and diagnostics run on worker threads and report through
  channels. The event loop redraws every 150 ms and never waits for a probe.

### Output contracts

* Standard output contains only the report (text or JSON).
* Informational notes and logs go to standard error.
* Every successful JSON document uses `netpulse.report/2` and the keys
  `schema`, `generated_at`, `netpulse_version`, `host`, `command`, `data`. An
  error document replaces `data` with `error`.
* Exit codes: `0` positive result, `1` negative measurement, `2` usage or
  refused request, `3` platform facility unavailable, `4` internal error.

## 5. Testing

* Unit tests live beside the code and cover parsing, classification, scope
  rules, JSON shape, exit codes and terminal rendering.
* `crates/netpulse-cli/tests/cli.rs` starts the real binary and checks help,
  version, JSON envelopes, configuration writing, and the refusal paths of
  discovery.
* `native/cpp/tests/native_tests.cpp` checks the ABI and the real operating
  system data (146 checks on Windows, 60 on Linux).
* The TUI needs an interactive terminal. It is not covered by automated tests
  and was not run interactively while this version was prepared; only its
  refusal to start without a terminal was checked.

Checks run while this version was prepared: `cargo fmt --all --check`,
`cargo clippy --locked --workspace --all-targets -- -D warnings` (for Windows
and, as a cross-target check, for `x86_64-unknown-linux-gnu`),
`cargo test --locked --workspace` (128 tests on Windows), the native tests and a
release build, all on Windows 11 with the GNU toolchain. The C++ native layer
was also compiled with g++ 14 and its native checks run under WSL2 Debian 13.

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs the same
formatting, lint, test and release-build steps on `windows-latest` (MSVC,
`CXX=cl`) and `ubuntu-latest` (g++), plus the native library tests with CTest
on Linux. That run passes: 128 Rust tests on Windows and 129 on Linux (the
Linux build adds one Unix-only ICMP unit test), as well as the release build
and native checks. The CI runner refuses ICMP sockets, so the loopback ICMP
tests there accept a `Permission` result and the Linux ICMP socket path is not
exercised end to end. The Linux and MSVC binaries were not smoke-tested by
hand.

## 6. Platform notes

The implementation has Windows and Linux branches. Windows 11 was built, tested
and measured while this version was prepared, with the GNU toolchain (128 Rust
tests, 146 native checks, release build) and in CI with MSVC. On Linux, CI
builds and tests the binary (`ubuntu-latest`: 129 Rust tests, release build,
native library tests with CTest), and the C++ native layer (`getifaddrs`,
`/proc` route and resolver readers) compiled with g++ 14 and passed its 60
native checks under WSL2 Debian 13. Linux was not smoke-tested by hand. The CI
runner refuses ICMP sockets, so the unprivileged datagram socket and
raw-socket fallback are covered only by unit tests, not by a live echo
exchange, and the interactive TUI has not been run on either platform. macOS
has no native branch: it is reported as unsupported rather than guessed.

Windows specifics:

* The Windows GNU Rust toolchain needs `rust-lld` as the linker on machines
  where LLVM-MinGW's `ld` is in `PATH`; otherwise binaries crash at startup
  with `0xC0000005`. See the README for the one-line environment setting.
* ICMP uses `IcmpSendEcho`/`Icmp6SendEcho2` from `iphlpapi`, which does not need
  administrator rights.
* The native interface table is capped at 48 interfaces, 12 addresses each and
  32 routes. The cap is reported (`count`/`total`), never hidden.
* Closed local TCP ports can time out instead of refusing; the text of the
  operating-system error is reported as-is.
