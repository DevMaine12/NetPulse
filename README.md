# NetPulse 2.0

NetPulse is a network diagnostics and engineering command line tool. It reads
real operating-system data through a C++20 native layer and measures
reachability with its own DNS, ICMP, TCP and route-trace code. The application,
text output, JSON output and terminal interface are written in Rust.

Every value in a report is measured or explicitly absent (`null` in JSON, `—` in
text). NetPulse does not fill gaps with guesses and does not declare a host
offline from one failed probe.

## Commands

| Command | What it does |
| --- | --- |
| `status` | Local snapshot: system, primary link, default gateway, DNS resolvers. |
| `interfaces [SELECTOR] [--all]` | Interface table with addresses, link state, MTU and speed; the detail view adds the MAC address and admin state. |
| `dns <NAME>` | Timed DNS lookup with its own UDP stub resolver (`A`, `AAAA`, `PTR`). |
| `ping <TARGET>` | ICMP echo requests with per-probe results and RTT statistics. |
| `tcp-check <TARGET>` | Opens one TCP connection and closes it; sends no application data. |
| `route <TARGET>` | Route trace with increasing TTL values. |
| `scan <CIDR> --yes` | Authorised ICMP discovery of one private IPv4 network (at most 256 probeable addresses). |
| `diagnostics [TARGET]` | Local and remote checks, each with a status and a suggestion. |
| `report` | One consolidated report as text or JSON, to standard output or a file. |
| `config` | Show, locate or create the TOML configuration file. |
| `tui` | Interactive terminal view with five tabs. |

All commands have `--help`. Every report command supports `--format json` and
the stable JSON envelope `netpulse.report/2`. `tui` is interactive and always
draws to the terminal, so `--format` does not apply to it. The full reference
is in [docs/CLI.md](docs/CLI.md), including the exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Positive result. |
| 1 | Negative result (unreachable, failed check, no answer). |
| 2 | Usage error or refused request (for example, discovery without `--yes`). |
| 3 | The platform does not offer a needed facility. |
| 4 | Internal error. |

## Example output

`netpulse dns example.com --type a` on a Windows 11 laptop:

```text
gh0$t_bytez · netpulse 2.0

▌ example.com · A
server        192.168.4.1:53
status        NOERROR (the resolver answered normally)
duration      19.331 ms

▌ answers
NAME         TTL  TYPE  DATA
──────────────────────────────────────
example.com  136  A     104.20.23.154
example.com  136  A     172.66.147.243

→ 104.20.23.154, 172.66.147.243
```

`netpulse ping 127.0.0.1 -c 2`:

```text
gh0$t_bytez · netpulse 2.0

▌ ping 127.0.0.1
address         127.0.0.1
method          Windows IP Helper API IcmpSendEcho (no elevation needed)

#  RESULT  RTT       RESPONDER  DETAIL
──────────────────────────────────────
1  reply   0.000 ms  127.0.0.1
2  reply   0.000 ms  127.0.0.1

▌ summary
  sent 2   received 2   loss 0.0%
  rtt min 0.00 ms   avg 0.00 ms   max 0.00 ms   stddev 0.00 ms
```

`netpulse scan 192.168.1.0/24` without confirmation (exit code 2):

```text
error: discovery request refused: discovery of 192.168.1.0/24 needs explicit authorisation. You must own the network or have written permission to assess it. Re-run with `--yes` after you confirm that.
hint: Only scan networks that you own or have written permission to assess. Scope is checked before any packet is sent.
```

`netpulse --format json status` starts with the shared envelope:

```json
{
  "schema": "netpulse.report/2",
  "generated_at": "2026-12-16T00:45:21Z",
  "netpulse_version": "2.0.0",
  "host": {
    "hostname": "workstation",
    "os": "Windows 11",
    "os_version": "10.0.26200",
    "arch": "x86_64",
    "platform": "windows"
  },
  "command": "status",
  "data": { }
}
```

(The host values above are placeholders; the real document contains every key with measured values.)

## Build

Requirements:

* Rust 1.85 or newer (the workspace uses the 2024 edition).
* CMake 3.20 or newer in `PATH` (or set `CMAKE`), and Ninja on Windows.
* A C++20 compiler: LLVM-MinGW (`winget install MartinStorsjo.LLVM-MinGW`) or
  MSVC Build Tools on Windows; `g++` or `clang++` on Linux.

### Windows

```powershell
winget install MartinStorsjo.LLVM-MinGW
cargo build --release
.\target\release\netpulse.exe status
```

The build script finds a C++20 compiler itself: `CXX`, then `clang++`,
`clang`, `g++` or `c++` in `PATH`, then the WinGet LLVM-MinGW package. On
Windows it requires Ninja. Set `CXX` to override the compiler.

With MSVC Build Tools (the default Rust toolchain on Windows), run the build
from a Developer PowerShell and set the compiler explicitly. The build script
does not search for `cl.exe` on its own.

```powershell
$env:CXX = "cl"
cargo build --release
.\target\release\netpulse.exe status
```

Install the Build Tools with the "Desktop development with C++" workload.

**Linker note for the GNU toolchain.** With the
`x86_64-pc-windows-gnu` Rust toolchain, rustc's GCC driver can pick up the
`ld` that LLVM-MinGW puts in `PATH`. Binaries linked that way crash at startup
with `0xC0000005` (access violation) before printing anything. Point rustc at
the `rust-lld` linker that ships with the Rust GNU toolchain:

```powershell
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = "$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\rust-lld.exe"
cargo build --release
```

Git Bash:

```bash
LLD="$HOME/.rustup/toolchains/stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$LLD" cargo build --release
```

The MSVC Rust toolchain is not affected by this problem.

### Linux

```bash
sudo apt-get install -y cmake ninja-build g++
cargo build --release
./target/release/netpulse status
```

### Native library tests

```bash
cmake -S . -B build/native -G Ninja -DNETPULSE_BUILD_NATIVE_TESTS=ON
cmake --build build/native
ctest --test-dir build/native --output-on-failure
```

## Tests and checks

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

The same checks and a release build run in GitHub Actions on Windows and Linux,
plus the native library tests on Linux (see
[.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Platform status

| Platform | Status |
| --- | --- |
| Windows 11, x86_64, GNU toolchain with LLVM-MinGW | Built and tested: 128 Rust tests, 146 native checks, release build. `status`, `interfaces`, `dns`, `ping` (IPv4 and IPv6), `tcp-check`, `route` (IPv4 and IPv6), `scan`, `diagnostics`, `report` and `config` were smoke-tested by hand, including JSON output. The TUI was not run interactively; only its refusal to start without a terminal was checked, so its screens are unverified. |
| Windows, x86_64, MSVC toolchain | Built and tested in CI: formatting, clippy, the 128 Rust tests and the release build pass with `CXX=cl`. Not smoke-tested by hand. |
| Linux, x86_64 (GitHub Actions `ubuntu-latest`; WSL2 Debian 13) | Built and tested in CI: formatting, clippy, 129 Rust tests, release build and native library tests pass. The native layer also passed its 60 native checks with g++ 14 under WSL2 Debian 13. Not smoke-tested by hand. The CI runner refused ICMP sockets, so the Linux ICMP socket path is covered only by unit tests. |
| macOS | Not supported; reported as unavailable, not guessed. |

Measured facts about the native layer:

* Windows: `GetAdaptersAddresses`, `GetIfEntry2`, `GetIpForwardTable2`,
  `RtlGetVersion`, `GetComputerNameExW`, `GetNativeSystemInfo`, plus
  `IcmpSendEcho`/`Icmp6SendEcho2` for ICMP; ICMP needs no elevation.
* Linux: `getifaddrs`, socket ioctls, `/sys/class/net`, `/proc/net/route`,
  `/proc/net/ipv6_route`, `/etc/resolv.conf`, `/etc/os-release` and `uname`;
  ICMP tries an unprivileged datagram socket first and falls back to a raw
  socket.
* Native tables are capped (48 interfaces, 12 addresses each, 32 routes, 12 DNS
  servers). The cap is reported as `count`/`total`, never hidden.

## Discovery safety

`netpulse scan` is deliberately narrow:

* it needs an explicit CIDR and the `--yes` confirmation,
* the whole network must be inside private, CGNAT, link-local or loopback IPv4
  space,
* it probes at most 256 probeable addresses with 1–32 workers,
* `--port` adds one TCP test only on hosts that answered ICMP; the result is
  `open`, `closed` (only on an explicit refusal) or `unknown` (for example a
  timeout, which never counts as closed),
* only ICMP echo (and that optional single TCP port) is sent. There is no
  stealth technique, spoofing or port sweep in the code.

Only scan networks that you own or have written permission to assess. The scope
check runs before any packet is sent.

## Repository layout

```text
crates/netpulse-native/   safe Rust wrapper and build script for the native library
crates/netpulse-core/     status, DNS, ICMP, TCP, route trace, discovery, diagnostics, config
crates/netpulse-cli/      command grammar, text theme, JSON output, TUI, exit codes
native/cpp/               C++20 library behind a stable C ABI (version 1)
docs/                     CLI reference, architecture, FFI contract, migration note
```

Documentation:

* [docs/CLI.md](docs/CLI.md) — commands, options, JSON envelope, configuration.
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — layers, measurement rules, testing, platforms.
* [docs/FFI.md](docs/FFI.md) — the C ABI, memory rules and how to change it.
* [docs/MIGRATION.md](docs/MIGRATION.md) — why there is no migrated Python code,
  and the rules any future import must follow.

## License

MIT. See [LICENSE](LICENSE).
