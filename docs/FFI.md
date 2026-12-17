# Native interface (C ABI version 1)

The C++20 library in `native/cpp` provides real operating-system network data to
Rust. The public contract is `native/cpp/include/netpulse_native.h`. This file
explains how to use it and how to change it safely.

## Functions

| Function | Output | Notes |
| --- | --- | --- |
| `np_abi_version()` | `uint32_t` | Must equal `NP_ABI_VERSION` (1). |
| `np_version_string()` | `const char*` | Static string, valid for the process lifetime. |
| `np_status_message(code, buffer, capacity)` | characters written | Explains a negative return code. |
| `np_system_info_query(out)` | `np_system_info` | Host name, OS name, version, architecture. |
| `np_interfaces_query(out)` | `np_interface_list` | All interfaces, including down ones. |
| `np_routes_query(out)` | `np_route_list` | Route table entries, capped at 32. |
| `np_dns_servers_query(out)` | `np_dns_list` | Resolvers on operational interfaces, capped at 12. |

Return codes: `NP_OK` (0), `NP_ERR_ARGUMENT`, `NP_ERR_BUFFER_TOO_SMALL`,
`NP_ERR_UNAVAILABLE`, `NP_ERR_PERMISSION`, `NP_ERR_OS_CALL`,
`NP_ERR_ABI_MISMATCH`, `NP_ERR_INTERNAL`. A negative code means the output holds
no usable data.

## Memory and layout rules

* The caller owns every buffer. The library never allocates memory that the
  caller must free and never keeps a pointer after it returns.
* Every list uses capacity-in, count-out. `total` is the number of entries the
  operating system reported; when `total > count`, the result was truncated.
* Capacity limits are fixed in the header: 48 interfaces, 12 addresses per
  interface, 32 routes and 12 DNS servers.
* Structures use `uint8_t`, `uint32_t`, `uint64_t` and fixed-size `char` arrays.
  No `std::string`, `std::vector`, exception or RTTI crosses the boundary. The
  library is compiled with `-fno-exceptions -fno-rtti` (or `/EHs-c- /GR-`).
* Character buffers are NUL terminated. Empty strings mean "not reported".
* Unknown values use documented markers: `NP_TRI_UNKNOWN` (2) for booleans,
  `NP_PREFIX_UNKNOWN` (255) for a missing prefix, `0` for an unknown MTU or
  speed, `mac_len = 0` for no MAC address.
* Addresses are binary. IPv4 uses 4 bytes in `raw`; IPv6 uses 16 bytes and may
  set `scope_id`. The caller formats them with the Rust standard library, so
  there is one text form in the application.
* The functions are re-entrant and thread-safe. They keep no mutable global
  state.

## Rust side

`crates/netpulse-native/src/lib.rs` is the only crate with `unsafe` FFI. It:

1. checks `np_abi_version()` before every call and rejects a mismatch,
2. zero-initialises the output structures (`Box` for the three large lists),
   sets their capacity and passes them to C,
3. checks the return code and turns it into `NativeError`,
4. reads fixed-size text fields with a bounded NUL scan and
   `String::from_utf8_lossy`; `CStr::from_ptr` is used only for the strings C
   returns by pointer (`np_version_string`, `np_status_message`),
5. converts binary addresses with `IpAddr::from` and prefix lengths with
   `Option<u8>`,
6. exposes safe values: `InterfaceSnapshot`, `Interface`, `InterfaceAddress`,
   `Route`, `MacAddress`, `SystemInfo` and `Vec<IpAddr>` for DNS servers.

The safe types are the only interface the core crate sees. This keeps the
unsafe code small and auditable.

## Build

The Rust build script drives CMake:

```powershell
# Windows, with LLVM-MinGW installed by winget
winget install MartinStorsjo.LLVM-MinGW
cargo build
```

With the Windows GNU Rust toolchain, set the linker to the toolchain's
`rust-lld` if binaries crash at startup with `0xC0000005`; the README has the
exact variable and path.

```bash
# Linux
sudo apt-get install -y cmake ninja-build g++
cargo build
```

Compiler discovery order in `build.rs`:

1. `CXX` (an absolute path or a name in `PATH`),
2. `clang++`, `clang`, `g++`, `c++` in `PATH`,
3. on Windows, the `clang-*.exe` driver from the WinGet LLVM-MinGW package.

A build without a C++20 compiler stops with an explanation. The native layer is
not optional: without it the application cannot read real interface data.

Useful environment variables:

| Variable | Effect |
| --- | --- |
| `CXX` | C++ compiler to use. |
| `CXXFLAGS` | Extra compiler flags. |
| `CMAKE` | CMake executable. |
| `NETPULSE_CMAKE_BUILD_TYPE` | `Release` (default), `Debug`, `RelWithDebInfo`. |

Build and run the native tests on their own:

```bash
cmake -S . -B build/native -G Ninja -DNETPULSE_BUILD_NATIVE_TESTS=ON
cmake --build build/native
ctest --test-dir build/native --output-on-failure
```

## Changing the ABI

1. Add the new function or field at the end of the structure.
2. Increase `NP_ABI_VERSION` for any layout change.
3. Update the Rust wrapper and its ABI check in the same commit.
4. Add an assertion to `native/cpp/tests/native_tests.cpp`.
5. Update the table in this document.

Never reorder or remove a field without a version change. The library is linked
statically today, but the contract is written so that a shared library remains
safe.

## What the library does not do

It does not send probes, resolve names, read credentials, or estimate values.
Ping, TCP, DNS and route traces live in Rust, where each measurement records its
method and timing. The native layer reports only what the operating system
states.
