//! Error type shared by the NetPulse core.
//!
//! Each variant carries enough context for the CLI to print an actionable
//! message. Errors never contain fabricated results: a failed operation has no
//! measurement attached to it.

use thiserror::Error;

/// Result alias used across the core crate.
pub type Result<T> = std::result::Result<T, CoreError>;

/// Everything that can go wrong inside NetPulse core.
#[derive(Debug, Error)]
pub enum CoreError {
    /// The native (C++) layer failed.
    #[error(transparent)]
    Native(#[from] netpulse_native::NativeError),

    /// A CIDR string could not be used for a discovery run.
    #[error("invalid target network `{input}`: {reason}")]
    Network {
        /// The text the user supplied.
        input: String,
        /// What is wrong with it.
        reason: String,
    },

    /// A host name is not a valid DNS name.
    #[error("`{name}` is not a valid DNS name: {reason}")]
    DnsName {
        /// The name the user supplied.
        name: String,
        /// What is wrong with it.
        reason: String,
    },

    /// The target name could not be resolved to any address.
    #[error("could not resolve `{host}`: {message}")]
    Resolution {
        /// The host the user supplied.
        host: String,
        /// Why resolution failed.
        message: String,
    },

    /// A configuration file could not be read, parsed or written.
    #[error("configuration problem: {message}")]
    Config {
        /// Description of the problem, including the path when relevant.
        message: String,
    },

    /// The discovery request did not satisfy the safety rules.
    #[error("discovery request refused: {0}")]
    DiscoveryRefused(String),

    /// An operating system facility is missing or was refused.
    #[error("{0}")]
    Unavailable(String),

    /// The operating system refused a privileged operation.
    #[error("{0}")]
    Permission(String),

    /// Any other I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A free-form error for cases that do not need their own variant.
    #[error("{0}")]
    Other(String),
}

impl CoreError {
    /// True when the operation failed because the platform does not offer it.
    pub fn is_unavailable(&self) -> bool {
        match self {
            Self::Unavailable(_) => true,
            Self::Native(error) => error.is_unavailable(),
            _ => false,
        }
    }
}
