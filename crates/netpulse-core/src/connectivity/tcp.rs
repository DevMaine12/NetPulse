//! TCP connection testing.
//!
//! The test opens a TCP connection with a timeout, records how long the
//! handshake took and closes the socket immediately. No application data is
//! written, so no protocol banner, authentication or command is sent. A refused
//! connection proves that a host answered on that address, which is useful: it
//! separates "filtered" from "closed".

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::error::{CoreError, Result};

use super::resolve_target;

/// Maximum number of addresses tried for one check.
const MAX_ADDRESS_ATTEMPTS: usize = 4;

/// TCP check parameters.
#[derive(Debug, Clone)]
pub struct TcpCheckConfig {
    /// Destination port.
    pub port: u16,
    /// Connection timeout.
    pub timeout: Duration,
}

/// One connection attempt against one address.
#[derive(Debug, Clone)]
pub struct TcpAttempt {
    /// Address that was tried.
    pub address: IpAddr,
    /// How long the attempt took.
    pub duration: Duration,
    /// True when the connection was established.
    pub connected: bool,
    /// Error description when it was not.
    pub error: Option<String>,
}

/// Result of a TCP check.
#[derive(Debug, Clone)]
pub struct TcpCheckOutcome {
    /// What the user asked for.
    pub target: String,
    /// Address that produced the outcome.
    pub address: IpAddr,
    /// Destination port.
    pub port: u16,
    /// True when a connection was established.
    pub connected: bool,
    /// Time until the connection was established, or until the attempt ended.
    pub duration: Duration,
    /// Error description when no connection was established.
    pub error: Option<String>,
    /// Local address of the connection when it succeeded.
    pub local_address: Option<SocketAddr>,
    /// Every attempt, in order.
    pub attempts: Vec<TcpAttempt>,
}

impl TcpCheckOutcome {
    /// One sentence that describes the outcome without guessing a cause.
    pub fn summary(&self) -> String {
        if self.connected {
            format!(
                "TCP {}:{} accepted a connection in {:.1} ms",
                self.address,
                self.port,
                self.duration.as_secs_f64() * 1_000.0
            )
        } else {
            format!(
                "TCP {}:{} did not accept a connection: {}",
                self.address,
                self.port,
                self.error.as_deref().unwrap_or("no detail")
            )
        }
    }

    /// True when the failure was a timeout, which says nothing about the host.
    pub fn is_timeout(&self) -> bool {
        self.error
            .as_deref()
            .is_some_and(|text| text.contains("before the timeout"))
    }
}

/// Describes a connection error in terms a network engineer can act on.
fn describe(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => {
            "the address answered but refused the connection (nothing is listening on that port)"
                .to_string()
        }
        io::ErrorKind::TimedOut => {
            "no answer before the timeout (a firewall may filter the port)".to_string()
        }
        io::ErrorKind::PermissionDenied => "the operating system denied the connection".to_string(),
        io::ErrorKind::NetworkUnreachable => {
            "the network is unreachable from this host".to_string()
        }
        io::ErrorKind::HostUnreachable => "the host is unreachable from this host".to_string(),
        io::ErrorKind::AddrNotAvailable => "the address is not available on this host".to_string(),
        _ => error.to_string(),
    }
}

/// Tests whether a TCP connection can be established.
pub fn tcp_check(
    target: &str,
    config: &TcpCheckConfig,
    prefer_ipv6: bool,
) -> Result<TcpCheckOutcome> {
    if config.port == 0 {
        return Err(CoreError::Other(
            "the destination port must be between 1 and 65535".to_string(),
        ));
    }
    let resolved = resolve_target(target, prefer_ipv6)?;
    let mut attempts: Vec<TcpAttempt> = Vec::new();
    let mut last_error: Option<(IpAddr, String, Duration)> = None;
    let mut total_started = Instant::now();

    for (index, address) in resolved
        .addresses
        .iter()
        .take(MAX_ADDRESS_ATTEMPTS)
        .enumerate()
    {
        if index > 0 {
            total_started = Instant::now();
        }
        let socket = SocketAddr::new(*address, config.port);
        let started = Instant::now();
        match TcpStream::connect_timeout(&socket, config.timeout) {
            Ok(stream) => {
                let elapsed = started.elapsed();
                let local = stream.local_addr().ok();
                // Closing immediately is deliberate: the check must not send or
                // receive any application data.
                drop(stream);
                attempts.push(TcpAttempt {
                    address: *address,
                    duration: elapsed,
                    connected: true,
                    error: None,
                });
                return Ok(TcpCheckOutcome {
                    target: resolved.input,
                    address: *address,
                    port: config.port,
                    connected: true,
                    duration: elapsed,
                    error: None,
                    local_address: local,
                    attempts,
                });
            }
            Err(error) => {
                let elapsed = started.elapsed();
                let description = describe(&error);
                attempts.push(TcpAttempt {
                    address: *address,
                    duration: elapsed,
                    connected: false,
                    error: Some(description.clone()),
                });
                last_error = Some((*address, description, elapsed));
            }
        }
    }

    let (address, error, duration) = last_error.unwrap_or((
        resolved.address,
        "no address was tried".to_string(),
        total_started.elapsed(),
    ));
    Ok(TcpCheckOutcome {
        target: resolved.input,
        address,
        port: config.port,
        connected: false,
        duration,
        error: Some(error),
        local_address: None,
        attempts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn config(port: u16) -> TcpCheckConfig {
        TcpCheckConfig {
            port,
            timeout: Duration::from_millis(400),
        }
    }

    #[test]
    fn connects_to_a_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let outcome = tcp_check("127.0.0.1", &config(port), false).unwrap();
        handle.join().unwrap();
        assert!(outcome.connected, "{}", outcome.summary());
        assert!(outcome.local_address.is_some());
        assert!(outcome.duration > Duration::ZERO);
        assert_eq!(outcome.port, port);
        assert_eq!(outcome.attempts.len(), 1);
        assert!(outcome.summary().contains("accepted"));
    }

    #[test]
    fn closed_port_reports_an_explicit_failure() {
        // Bind and drop to get a port that is very likely free. Some Windows
        // configurations drop the reset packet instead of refusing, so both
        // "refused" and "timed out" are valid, but the text must say which.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let outcome = tcp_check("127.0.0.1", &config(port), false).unwrap();
        assert!(!outcome.connected);
        let error = outcome
            .error
            .as_deref()
            .expect("a failure must carry an explanation");
        assert!(
            error.contains("refused") || error.contains("timeout"),
            "unexpected error: {error}"
        );
        assert_eq!(outcome.attempts.len(), 1);
        assert!(outcome.duration > Duration::ZERO);
        assert!(!outcome.summary().contains("accepted"));
    }

    #[test]
    fn rejects_port_zero() {
        assert!(tcp_check("127.0.0.1", &config(0), false).is_err());
    }

    #[test]
    fn error_descriptions_are_explicit() {
        let refused = describe(&io::Error::from(io::ErrorKind::ConnectionRefused));
        assert!(refused.contains("refused"));
        let timeout = describe(&io::Error::from(io::ErrorKind::TimedOut));
        assert!(timeout.contains("firewall"));
        let denied = describe(&io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(denied.contains("denied"));
    }

    #[test]
    fn timeout_outcomes_are_recognised() {
        let outcome = TcpCheckOutcome {
            target: "127.0.0.1".to_string(),
            address: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            port: 443,
            connected: false,
            duration: Duration::from_millis(400),
            error: Some(describe(&io::Error::from(io::ErrorKind::TimedOut))),
            local_address: None,
            attempts: Vec::new(),
        };
        assert!(outcome.is_timeout());
        let refused = TcpCheckOutcome {
            error: Some(describe(&io::Error::from(io::ErrorKind::ConnectionRefused))),
            ..outcome
        };
        assert!(!refused.is_timeout());
    }
}
