//! NetPulse core: the networking, measurement and reporting engine.
//!
//! The crate is layered so that each module can be tested on its own:
//!
//! ```text
//! net.rs          IPv4 CIDR arithmetic and discovery scope rules
//! interfaces.rs   selection rules over the native interface table
//! status.rs       local configuration snapshot with availability notes
//! dns/            DNS wire format plus a stub resolver
//! connectivity/   ICMP echo and TCP connection tests
//! route.rs        route-path diagnostics
//! discovery.rs    authorised local network discovery
//! diagnostics.rs  the combined check engine
//! report.rs       JSON envelope and host description
//! config.rs       TOML configuration
//! time.rs         RFC 3339 timestamps and duration helpers
//! ```
//!
//! Everything that returns a measurement also states how it was measured. No
//! module substitutes a default value for a failed probe.

pub mod config;
pub mod connectivity;
pub mod diagnostics;
pub mod discovery;
pub mod dns;
pub mod error;
pub mod interfaces;
pub mod net;
pub mod report;
pub mod route;
pub mod status;
pub mod time;

pub use error::{CoreError, Result};

/// Version of the application, taken from the crate metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Schema identifier used by every JSON document.
pub const JSON_SCHEMA: &str = "netpulse.report/2";
