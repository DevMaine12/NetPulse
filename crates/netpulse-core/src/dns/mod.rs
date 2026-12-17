//! A small stub DNS resolver.
//!
//! NetPulse talks DNS itself instead of asking the platform, because a network
//! engineer needs to know which resolver answered, how long it took and which
//! response code came back. The client:
//!
//! * sends one recursive query over UDP to a chosen server,
//! * times the exchange with a monotonic clock,
//! * ignores stray datagrams from other addresses,
//! * tries the next configured server when one fails, and
//! * reports the outcome instead of guessing a cause.
//!
//! Only query construction and response parsing live in `message`; every
//! network operation is here.

pub mod message;

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use crate::error::{CoreError, Result};

pub use message::{Answer, QueryType, RecordData, ResponseCode, validate_name};

/// Number of datagrams sent to one server, including the first attempt.
const DEFAULT_RETRIES: u8 = 1;

static NEXT_ID: AtomicU16 = AtomicU16::new(0x1D2F);

/// Returns a transaction identifier.
///
/// A stub resolver needs uniqueness per outstanding query, not cryptographic
/// randomness. A counter seeds from the clock and the process id, then advances,
/// which is enough to reject stale datagrams from an earlier run.
fn next_id() -> u16 {
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos() as u16)
        .unwrap_or(0);
    NEXT_ID.fetch_add(1, Ordering::Relaxed) ^ seed ^ (std::process::id() as u16)
}

/// One attempt against one resolver.
#[derive(Debug, Clone)]
pub struct QueryAttempt {
    /// The server that was asked.
    pub server: IpAddr,
    /// How long the attempt took.
    pub duration: Duration,
    /// Error text when the attempt failed.
    pub error: Option<String>,
    /// Response code when the server answered.
    pub response_code: Option<ResponseCode>,
}

/// Why a lookup produced no records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFailure {
    /// No resolver is configured.
    NoResolver,
    /// No server answered before the timeout.
    Timeout,
    /// The query could not be sent or received.
    Network(String),
    /// The server answered with a failure code.
    Service(ResponseCode),
    /// The server answered successfully but without the requested record.
    NoAnswers,
    /// The response could not be parsed.
    Malformed(String),
}

impl DnsFailure {
    /// Stable category for JSON output.
    pub fn category(&self) -> &'static str {
        match self {
            Self::NoResolver => "no-resolver",
            Self::Timeout => "timeout",
            Self::Network(_) => "network",
            Self::Service(_) => "service",
            Self::NoAnswers => "no-answers",
            Self::Malformed(_) => "malformed",
        }
    }

    /// One sentence for a human reader.
    pub fn summary(&self) -> String {
        match self {
            Self::NoResolver => "no DNS resolver is configured".to_string(),
            Self::Timeout => "the resolver did not answer before the timeout".to_string(),
            Self::Network(detail) => format!("the query could not be completed: {detail}"),
            Self::Service(code) => format!("{} ({})", code.explanation(), code.as_str()),
            Self::NoAnswers => "the resolver answered without the requested record".to_string(),
            Self::Malformed(detail) => {
                format!("the resolver answered with an unreadable message: {detail}")
            }
        }
    }
}

/// Result of one lookup.
#[derive(Debug, Clone)]
pub struct DnsOutcome {
    /// Canonical name that was asked for.
    pub name: String,
    /// Record type that was requested.
    pub query_type: QueryType,
    /// Total time spent, including retries.
    pub duration: Duration,
    /// The server that produced the reported answer.
    pub server: Option<IpAddr>,
    /// Every attempt, in order.
    pub attempts: Vec<QueryAttempt>,
    /// Records the resolver returned.
    pub answers: Vec<Answer>,
    /// Final response code, when a server answered.
    pub response_code: Option<ResponseCode>,
    /// True when the response had the truncation bit set.
    pub truncated: bool,
    /// Set when the lookup produced no usable record.
    pub failure: Option<DnsFailure>,
}

impl DnsOutcome {
    /// True when at least one record was returned.
    pub fn is_success(&self) -> bool {
        self.failure.is_none() && !self.answers.is_empty()
    }

    /// Addresses from the A and AAAA records.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.answers
            .iter()
            .filter_map(|answer| answer.data.address())
            .collect()
    }

    /// Canonical names from CNAME records, which explain redirects.
    pub fn aliases(&self) -> Vec<String> {
        self.answers
            .iter()
            .filter_map(|answer| match &answer.data {
                RecordData::Cname(name) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    /// One line that describes the outcome, used by the CLI and the diagnostics.
    pub fn summary(&self) -> String {
        match &self.failure {
            None => {
                let addresses = self.addresses();
                if addresses.is_empty() {
                    "the lookup produced no address records".to_string()
                } else {
                    addresses
                        .iter()
                        .map(|address| address.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            }
            Some(failure) => failure.summary(),
        }
    }

    /// True when the outcome is a definitive "this name does not exist".
    pub fn is_nxdomain(&self) -> bool {
        matches!(
            self.failure,
            Some(DnsFailure::Service(ResponseCode::NameError))
        )
    }

    /// True when no server answered at all.
    pub fn is_timeout(&self) -> bool {
        matches!(self.failure, Some(DnsFailure::Timeout))
    }
}

/// A resolver configuration: servers, port, timeout and retries.
#[derive(Debug, Clone)]
pub struct Resolver {
    servers: Vec<IpAddr>,
    port: u16,
    timeout: Duration,
    retries: u8,
}

impl Resolver {
    /// Builds a resolver for port 53.
    pub fn new(servers: Vec<IpAddr>, timeout: Duration, retries: u8) -> Self {
        Self {
            servers,
            port: 53,
            timeout,
            retries,
        }
    }

    /// Builds a resolver for a specific port. Used by the tests, which run a
    /// local mock server, and by `--server` when a port is given.
    pub fn with_port(servers: Vec<IpAddr>, port: u16, timeout: Duration, retries: u8) -> Self {
        Self {
            servers,
            port,
            timeout,
            retries,
        }
    }

    /// Builds a resolver from the DNS servers the operating system reports.
    ///
    /// The second value is the reason when no resolver could be built, so the
    /// caller can distinguish "no DNS is configured" from "the list could not be
    /// read".
    pub fn system(timeout: Duration) -> (Option<Self>, Option<String>) {
        match netpulse_native::dns_servers() {
            Ok(servers) if !servers.is_empty() => {
                (Some(Self::new(servers, timeout, DEFAULT_RETRIES)), None)
            }
            Ok(_) => (
                None,
                Some("the operating system reports no DNS servers".to_string()),
            ),
            Err(error) => (None, Some(error.to_string())),
        }
    }

    /// The configured servers.
    pub fn servers(&self) -> &[IpAddr] {
        &self.servers
    }

    /// The UDP port used for queries.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The timeout for one attempt.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Resolves a name, returning the outcome even when the lookup failed.
    ///
    /// An error is returned only for input that cannot be turned into a query
    /// (an invalid name or no resolver). A timeout is a measurement result, not
    /// a programming error.
    pub fn query(&self, name: &str, query_type: QueryType) -> Result<DnsOutcome> {
        let canonical = validate_name(name).map_err(|reason| CoreError::DnsName {
            name: name.to_string(),
            reason,
        })?;
        if self.servers.is_empty() {
            return Ok(DnsOutcome::failure(
                canonical,
                query_type,
                Duration::ZERO,
                DnsFailure::NoResolver,
            ));
        }

        let started = Instant::now();
        let mut attempts: Vec<QueryAttempt> = Vec::new();
        let mut last_answered: Option<(IpAddr, message::Response, Duration)> = None;
        let mut last_failure = DnsFailure::NoResolver;

        'servers: for server in &self.servers {
            for _attempt in 0..=self.retries {
                let id = next_id();
                let query = message::build_query(id, &canonical, query_type);
                let attempt_started = Instant::now();
                match exchange(*server, self.port, &query, id, self.timeout) {
                    Ok(response) => {
                        let elapsed = attempt_started.elapsed();
                        attempts.push(QueryAttempt {
                            server: *server,
                            duration: elapsed,
                            error: None,
                            response_code: Some(response.response_code),
                        });
                        let success = response.response_code.is_success();
                        // A name error is a definitive answer; another server
                        // would only repeat it. Server failures are retried on
                        // the next configured resolver.
                        let definitive = response.response_code == ResponseCode::NameError;
                        if !success {
                            last_failure = DnsFailure::Service(response.response_code);
                        }
                        last_answered = Some((*server, response, elapsed));
                        if success || definitive {
                            break 'servers;
                        }
                    }
                    Err(error) => {
                        let elapsed = attempt_started.elapsed();
                        attempts.push(QueryAttempt {
                            server: *server,
                            duration: elapsed,
                            error: Some(error.to_string()),
                            response_code: None,
                        });
                        last_failure = classify(&error);
                    }
                }
            }
        }

        let total = started.elapsed();
        let Some((server, response, _)) = last_answered else {
            return Ok(DnsOutcome {
                name: canonical,
                query_type,
                duration: total,
                server: attempts.last().map(|attempt| attempt.server),
                attempts,
                answers: Vec::new(),
                response_code: None,
                truncated: false,
                failure: Some(last_failure),
            });
        };

        let failure = if !response.response_code.is_success() {
            Some(DnsFailure::Service(response.response_code))
        } else if response.answers.is_empty() {
            Some(DnsFailure::NoAnswers)
        } else {
            None
        };

        Ok(DnsOutcome {
            name: canonical,
            query_type,
            duration: total,
            server: Some(server),
            attempts,
            answers: response.answers,
            response_code: Some(response.response_code),
            truncated: response.truncated,
            failure,
        })
    }

    /// Looks up the reverse (PTR) name of an address.
    pub fn query_reverse(&self, address: IpAddr) -> Result<DnsOutcome> {
        let name = message::reverse_name(address);
        let outcome = self.query(&name, QueryType::Ptr)?;
        Ok(outcome)
    }
}

impl DnsOutcome {
    fn failure(
        name: String,
        query_type: QueryType,
        duration: Duration,
        failure: DnsFailure,
    ) -> Self {
        Self {
            name,
            query_type,
            duration,
            server: None,
            attempts: Vec::new(),
            answers: Vec::new(),
            response_code: None,
            truncated: false,
            failure: Some(failure),
        }
    }
}

fn classify(error: &io::Error) -> DnsFailure {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => DnsFailure::Timeout,
        io::ErrorKind::ConnectionRefused => {
            DnsFailure::Network("the resolver refused the UDP datagram".to_string())
        }
        io::ErrorKind::InvalidData => DnsFailure::Malformed(error.to_string()),
        _ => DnsFailure::Network(error.to_string()),
    }
}

/// Sends one query and waits for the matching response.
fn exchange(
    server: IpAddr,
    port: u16,
    query: &[u8],
    id: u16,
    timeout: Duration,
) -> io::Result<message::Response> {
    if timeout.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "timeout must be larger than zero",
        ));
    }
    let bind: SocketAddr = match server {
        IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        IpAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let socket = UdpSocket::bind(bind)?;
    socket.send_to(query, SocketAddr::new(server, port))?;

    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the resolver did not answer",
            ));
        }
        socket.set_read_timeout(Some(remaining))?;
        let (length, from) = socket.recv_from(&mut buffer)?;
        if from.ip() != server {
            continue; // ignore datagrams from unexpected sources
        }
        match message::parse(&buffer[..length], id) {
            Ok(response) => return Ok(response),
            Err(message::ParseError::IdMismatch { .. }) => continue, // stale answer
            Err(error) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    error.to_string(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::thread;

    /// Builds a response for a received query: copies the header and the
    /// question, sets the given flags and appends one A record when asked.
    fn response_for(query: &[u8], rcode: u8, address: Option<[u8; 4]>) -> Vec<u8> {
        let mut response = query.to_vec();
        response[2] = 0x81; // QR=1, RD=1
        response[3] = 0x80 | rcode; // RA=1
        let answer_count: u16 = address.map(|_| 1).unwrap_or(0);
        response[6] = (answer_count >> 8) as u8;
        response[7] = answer_count as u8;
        if let Some(octets) = address {
            response.extend_from_slice(&[0xC0, 0x0C]);
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&300u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&octets);
        }
        response
    }

    /// Starts a mock resolver that answers one query and returns its port.
    fn start_mock(
        rcode: u8,
        address: Option<[u8; 4]>,
        respond: bool,
    ) -> (u16, thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("mock socket");
        let port = socket.local_addr().expect("mock address").port();
        let handle = thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            if let Ok((length, from)) = socket.recv_from(&mut buffer) {
                if respond {
                    let response = response_for(&buffer[..length], rcode, address);
                    let _ = socket.send_to(&response, from);
                }
            }
        });
        (port, handle)
    }

    fn local_resolver(port: u16, timeout: Duration) -> Resolver {
        Resolver::with_port(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], port, timeout, 0)
    }

    #[test]
    fn resolves_a_record_against_a_mock_server() {
        let (port, handle) = start_mock(0, Some([192, 168, 1, 1]), true);
        let resolver = local_resolver(port, Duration::from_millis(800));
        let outcome = resolver.query("Example.COM", QueryType::A).unwrap();
        handle.join().unwrap();
        assert!(outcome.is_success(), "{}", outcome.summary());
        assert_eq!(
            outcome.addresses(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))]
        );
        assert_eq!(outcome.attempts.len(), 1);
        assert_eq!(outcome.attempts[0].server, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(outcome.duration > Duration::ZERO);
        assert_eq!(outcome.name, "example.com");
        assert_eq!(outcome.answers[0].ttl, 300);
    }

    #[test]
    fn reports_nxdomain_from_the_server() {
        let (port, handle) = start_mock(3, None, true);
        let outcome = local_resolver(port, Duration::from_millis(800))
            .query("missing.example", QueryType::A)
            .unwrap();
        handle.join().unwrap();
        assert!(!outcome.is_success());
        assert!(outcome.is_nxdomain());
        assert_eq!(outcome.failure.as_ref().unwrap().category(), "service");
        assert!(outcome.summary().contains("NXDOMAIN"));
    }

    #[test]
    fn reports_a_silent_server_as_timeout() {
        let (port, handle) = start_mock(0, None, false);
        let outcome = local_resolver(port, Duration::from_millis(120))
            .query("example.com", QueryType::A)
            .unwrap();
        handle.join().unwrap();
        assert!(!outcome.is_success());
        assert!(outcome.is_timeout());
        assert_eq!(outcome.failure.as_ref().unwrap().category(), "timeout");
        assert!(outcome.server.is_some(), "the attempted server is recorded");
        assert!(outcome.duration >= Duration::from_millis(100));
    }

    #[test]
    fn invalid_names_are_errors_not_measurements() {
        let resolver = local_resolver(9, Duration::from_millis(100));
        assert!(matches!(
            resolver.query("", QueryType::A),
            Err(CoreError::DnsName { .. })
        ));
        assert!(matches!(
            resolver.query("1.2.3.4", QueryType::A),
            Err(CoreError::DnsName { .. })
        ));
        assert!(matches!(
            resolver.query("bad name", QueryType::A),
            Err(CoreError::DnsName { .. })
        ));
    }

    #[test]
    fn empty_server_list_reports_no_resolver() {
        let resolver = Resolver::new(Vec::new(), Duration::from_millis(100), 0);
        let outcome = resolver.query("example.com", QueryType::A).unwrap();
        assert_eq!(outcome.failure, Some(DnsFailure::NoResolver));
        assert_eq!(outcome.failure.unwrap().category(), "no-resolver");
    }

    #[test]
    fn reverse_lookup_builds_a_ptr_query() {
        let (port, handle) = start_mock(0, None, true);
        let outcome = local_resolver(port, Duration::from_millis(800))
            .query_reverse("192.168.1.5".parse().unwrap())
            .unwrap();
        handle.join().unwrap();
        assert_eq!(outcome.name, "5.1.168.192.in-addr.arpa");
        assert_eq!(outcome.query_type, QueryType::Ptr);
    }

    #[test]
    fn failure_text_is_explicit() {
        assert!(DnsFailure::Timeout.summary().contains("did not answer"));
        assert!(
            DnsFailure::NoAnswers
                .summary()
                .contains("without the requested record")
        );
        assert_eq!(DnsFailure::NoResolver.category(), "no-resolver");
        assert!(
            DnsFailure::Malformed("x".into())
                .summary()
                .contains("unreadable")
        );
    }
}
