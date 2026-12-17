//! DNS wire format: query construction and response parsing.
//!
//! Only the parts NetPulse needs are implemented: one question, and the A, AAAA,
//! CNAME and PTR records of the answer section. Name compression pointers are
//! followed with a hard jump limit, and every read is bounds checked, so a
//! malformed or hostile response produces an error instead of a panic.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Length of the fixed DNS header.
pub const HEADER_LEN: usize = 12;

/// Largest allowed length of a name without the trailing dot.
pub const MAX_NAME_LEN: usize = 253;

/// Largest allowed length of one label.
pub const MAX_LABEL_LEN: usize = 63;

const CLASS_IN: u16 = 1;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;

/// Record types NetPulse can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QueryType {
    /// IPv4 address record.
    A,
    /// IPv6 address record.
    Aaaa,
    /// Reverse mapping record.
    Ptr,
}

impl QueryType {
    /// Numeric type code.
    pub fn code(self) -> u16 {
        match self {
            Self::A => TYPE_A,
            Self::Aaaa => TYPE_AAAA,
            Self::Ptr => TYPE_PTR,
        }
    }

    /// Upper-case label used in reports.
    pub fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Ptr => "PTR",
        }
    }
}

impl fmt::Display for QueryType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Response code from the DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    /// The query succeeded.
    NoError,
    /// The server could not interpret the query.
    FormatError,
    /// The server failed internally.
    ServerFailure,
    /// The name does not exist.
    NameError,
    /// The server does not implement the query type.
    NotImplemented,
    /// The server refused the query.
    Refused,
    /// Any other code.
    Other(u8),
}

impl ResponseCode {
    /// Maps a four bit response code.
    pub fn from_code(code: u8) -> Self {
        match code & 0x0F {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NameError,
            4 => Self::NotImplemented,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }

    /// Stable name as used by `dig`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoError => "NOERROR",
            Self::FormatError => "FORMERR",
            Self::ServerFailure => "SERVFAIL",
            Self::NameError => "NXDOMAIN",
            Self::NotImplemented => "NOTIMP",
            Self::Refused => "REFUSED",
            Self::Other(_) => "RCODE",
        }
    }

    /// One sentence that explains what the code means. It deliberately does not
    /// guess why the server answered this way.
    pub fn explanation(self) -> &'static str {
        match self {
            Self::NoError => "the resolver answered normally",
            Self::FormatError => "the resolver could not interpret the query",
            Self::ServerFailure => "the resolver reported an internal failure",
            Self::NameError => "the resolver reports that the name does not exist",
            Self::NotImplemented => "the resolver does not support this query type",
            Self::Refused => "the resolver refused the query",
            Self::Other(_) => "the resolver returned an unrecognised response code",
        }
    }

    /// True for NOERROR.
    pub fn is_success(self) -> bool {
        matches!(self, Self::NoError)
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Data of one answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Canonical name alias.
    Cname(String),
    /// Reverse mapping name.
    Ptr(String),
}

impl RecordData {
    /// Numeric type code.
    pub fn type_code(&self) -> u16 {
        match self {
            Self::A(_) => TYPE_A,
            Self::Aaaa(_) => TYPE_AAAA,
            Self::Cname(_) => TYPE_CNAME,
            Self::Ptr(_) => TYPE_PTR,
        }
    }

    /// Upper-case type label.
    pub fn type_label(&self) -> &'static str {
        match self {
            Self::A(_) => "A",
            Self::Aaaa(_) => "AAAA",
            Self::Cname(_) => "CNAME",
            Self::Ptr(_) => "PTR",
        }
    }

    /// The address for A and AAAA records.
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Self::A(v4) => Some(IpAddr::V4(*v4)),
            Self::Aaaa(v6) => Some(IpAddr::V6(*v6)),
            _ => None,
        }
    }

    /// Text form of the record data.
    pub fn text(&self) -> String {
        match self {
            Self::A(v4) => v4.to_string(),
            Self::Aaaa(v6) => v6.to_string(),
            Self::Cname(name) | Self::Ptr(name) => name.clone(),
        }
    }
}

impl fmt::Display for RecordData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text())
    }
}

/// One answer record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Owner name of the record.
    pub name: String,
    /// Time to live in seconds as reported by the resolver.
    pub ttl: u32,
    /// Record data.
    pub data: RecordData,
}

/// Parsed response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Transaction identifier.
    pub id: u16,
    /// Response code.
    pub response_code: ResponseCode,
    /// True when the response was cut short (TC bit).
    pub truncated: bool,
    /// True when the answer came from an authoritative server.
    pub authoritative: bool,
    /// True when the server offers recursion.
    pub recursion_available: bool,
    /// Answers NetPulse understands.
    pub answers: Vec<Answer>,
}

/// Reason a response could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// Fewer bytes than the header requires.
    TooShort,
    /// The identifier does not match the query.
    IdMismatch {
        /// Identifier NetPulse sent.
        expected: u16,
        /// Identifier in the response.
        found: u16,
    },
    /// The QR bit is not set.
    NotAResponse,
    /// A name ran past the end of the message.
    TruncatedName,
    /// A label uses a reserved length encoding.
    BadLabel,
    /// A compression pointer loops.
    CompressionLoop,
    /// A record is longer than the message.
    TruncatedRecord,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => formatter.write_str("the DNS message is shorter than its header"),
            Self::IdMismatch { expected, found } => {
                write!(
                    formatter,
                    "DNS identifier mismatch: expected {expected:#06x}, received {found:#06x}"
                )
            }
            Self::NotAResponse => formatter.write_str("the DNS message is a query, not a response"),
            Self::TruncatedName => {
                formatter.write_str("a DNS name runs past the end of the message")
            }
            Self::BadLabel => formatter.write_str("a DNS label uses a reserved length encoding"),
            Self::CompressionLoop => formatter.write_str("a DNS compression pointer loops"),
            Self::TruncatedRecord => {
                formatter.write_str("a DNS record runs past the end of the message")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Validates and canonicalises a name for a query.
///
/// The trailing dot is accepted and dropped, letters are lower-cased, and an IP
/// literal is rejected because it needs no lookup. Underscores are accepted
/// because service records use them.
pub fn validate_name(name: &str) -> std::result::Result<String, String> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("the name is empty".to_string());
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Err("this is an IP address, not a DNS name".to_string());
    }
    if trimmed.len() > MAX_NAME_LEN {
        return Err(format!(
            "the name has {} characters; the limit is {MAX_NAME_LEN}",
            trimmed.len()
        ));
    }
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err("the name contains an empty label (two dots in a row)".to_string());
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(format!(
                "label `{label}` has {} characters; the limit is {MAX_LABEL_LEN}",
                label.len()
            ));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(format!(
                "label `{label}` contains a character that a DNS name cannot contain"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "label `{label}` must not start or end with a hyphen"
            ));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Builds a recursive query for `name`.
///
/// The caller must pass a name that `validate_name` accepted.
pub fn build_query(id: u16, name: &str, query_type: QueryType) -> Vec<u8> {
    let mut message = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    message.extend_from_slice(&1u16.to_be_bytes()); // one question
    message.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // answer, authority, additional counts
    for label in name.trim_end_matches('.').split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&query_type.code().to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    message
}

/// Reads a possibly compressed name at `*cursor` and advances the cursor past
/// the name as it appears in the message.
fn read_name(bytes: &[u8], cursor: &mut usize) -> std::result::Result<String, ParseError> {
    let mut labels: Vec<String> = Vec::new();
    let mut position = *cursor;
    let mut after_name = *cursor;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut total_length = 0usize;

    loop {
        let length = *bytes.get(position).ok_or(ParseError::TruncatedName)? as usize;
        if length == 0 {
            position += 1;
            if !jumped {
                after_name = position;
            }
            break;
        }
        if length & 0xC0 == 0xC0 {
            let low = *bytes.get(position + 1).ok_or(ParseError::TruncatedName)? as usize;
            let pointer = ((length & 0x3F) << 8) | low;
            if !jumped {
                after_name = position + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 32 {
                return Err(ParseError::CompressionLoop);
            }
            if pointer >= bytes.len() {
                return Err(ParseError::TruncatedName);
            }
            position = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return Err(ParseError::BadLabel);
        }
        let start = position + 1;
        let end = start.checked_add(length).ok_or(ParseError::TruncatedName)?;
        let label = bytes.get(start..end).ok_or(ParseError::TruncatedName)?;
        total_length += length + 1;
        if total_length > MAX_NAME_LEN + 1 {
            return Err(ParseError::BadLabel);
        }
        labels.push(String::from_utf8_lossy(label).into_owned());
        if labels.len() > 127 {
            return Err(ParseError::BadLabel);
        }
        position = end;
    }

    *cursor = after_name;
    Ok(labels.join("."))
}

/// Parses a response and keeps the records NetPulse understands.
pub fn parse(bytes: &[u8], expected_id: u16) -> std::result::Result<Response, ParseError> {
    if bytes.len() < HEADER_LEN {
        return Err(ParseError::TooShort);
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    if id != expected_id {
        return Err(ParseError::IdMismatch {
            expected: expected_id,
            found: id,
        });
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & 0x8000 == 0 {
        return Err(ParseError::NotAResponse);
    }
    let question_count = u16::from_be_bytes([bytes[4], bytes[5]]);
    let answer_count = u16::from_be_bytes([bytes[6], bytes[7]]);
    let response_code = ResponseCode::from_code((flags & 0x000F) as u8);

    let mut cursor = HEADER_LEN;
    for _ in 0..question_count {
        read_name(bytes, &mut cursor)?;
        cursor = cursor.checked_add(4).ok_or(ParseError::TruncatedRecord)?;
        if cursor > bytes.len() {
            return Err(ParseError::TruncatedRecord);
        }
    }

    let mut answers = Vec::with_capacity(answer_count.min(16) as usize);
    for _ in 0..answer_count {
        let name = read_name(bytes, &mut cursor)?;
        let header = bytes
            .get(cursor..cursor.checked_add(10).ok_or(ParseError::TruncatedRecord)?)
            .ok_or(ParseError::TruncatedRecord)?;
        let record_type = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let data_length = u16::from_be_bytes([header[8], header[9]]) as usize;
        let data_start = cursor + 10;
        let data_end = data_start
            .checked_add(data_length)
            .ok_or(ParseError::TruncatedRecord)?;
        let data = bytes
            .get(data_start..data_end)
            .ok_or(ParseError::TruncatedRecord)?;

        if class == CLASS_IN {
            let parsed = match record_type {
                TYPE_A if data.len() == 4 => Some(RecordData::A(Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                ))),
                TYPE_AAAA if data.len() == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(data);
                    Some(RecordData::Aaaa(Ipv6Addr::from(octets)))
                }
                TYPE_CNAME => {
                    let mut name_cursor = data_start;
                    read_name(bytes, &mut name_cursor)
                        .ok()
                        .map(RecordData::Cname)
                }
                TYPE_PTR => {
                    let mut name_cursor = data_start;
                    read_name(bytes, &mut name_cursor).ok().map(RecordData::Ptr)
                }
                _ => None,
            };
            if let Some(parsed) = parsed {
                answers.push(Answer {
                    name,
                    ttl,
                    data: parsed,
                });
            }
        }
        cursor = data_end;
    }

    Ok(Response {
        id,
        response_code,
        truncated: flags & 0x0200 != 0,
        authoritative: flags & 0x0400 != 0,
        recursion_available: flags & 0x0080 != 0,
        answers,
    })
}

/// Builds the reverse lookup name for an address.
pub fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(v6) => {
            let mut text = String::with_capacity(74);
            for byte in v6.octets().iter().rev() {
                text.push_str(&format!("{:x}.{:x}.", byte & 0x0F, byte >> 4));
            }
            text.push_str("ip6.arpa");
            text
        }
    }
}

/// Convenience wrapper: the address for A and AAAA records.
pub fn answer_address(answer: &Answer) -> Option<IpAddr> {
    answer.data.address()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with(answers: &[(u16, u32, &[u8])], rcode: u8, truncated: bool) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&0x1234u16.to_be_bytes());
        let mut flags = 0x8000u16 | 0x0080 | u16::from(rcode);
        if truncated {
            flags |= 0x0200;
        }
        message.extend_from_slice(&flags.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes()); // questions
        message.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        message.extend_from_slice(&[0, 0, 0, 0]);
        // question: example.com A IN
        message.push(7);
        message.extend_from_slice(b"example");
        message.push(3);
        message.extend_from_slice(b"com");
        message.push(0);
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        // answers, all with a compression pointer to offset 12
        for (record_type, ttl, data) in answers {
            message.extend_from_slice(&[0xC0, 0x0C]);
            message.extend_from_slice(&record_type.to_be_bytes());
            message.extend_from_slice(&1u16.to_be_bytes());
            message.extend_from_slice(&ttl.to_be_bytes());
            message.extend_from_slice(&(data.len() as u16).to_be_bytes());
            message.extend_from_slice(data);
        }
        message
    }

    #[test]
    fn builds_a_query() {
        let query = build_query(0xABCD, "example.com", QueryType::A);
        assert_eq!(query.len(), HEADER_LEN + 13 + 4);
        assert_eq!(&query[..2], &[0xAB, 0xCD]);
        assert_eq!(u16::from_be_bytes([query[2], query[3]]), 0x0100);
        assert_eq!(&query[12..14], &[7, b'e']);
        assert_eq!(*query.last().unwrap(), 1);
        let aaaa = build_query(1, "example.com", QueryType::Aaaa);
        assert_eq!(&aaaa[aaaa.len() - 4..aaaa.len() - 2], &[0, 28]);
    }

    #[test]
    fn parses_address_records() {
        let bytes = response_with(
            &[
                (TYPE_A, 300, &[93, 184, 216, 34]),
                (
                    TYPE_AAAA,
                    60,
                    &[
                        0x26, 0x06, 0x28, 0, 0, 0x02, 0x20, 1, 0, 0x48, 0x18, 0x93, 0x25, 0xC8,
                        0x19, 0x46,
                    ],
                ),
            ],
            0,
            false,
        );
        let response = parse(&bytes, 0x1234).unwrap();
        assert_eq!(response.response_code, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 2);
        assert_eq!(response.answers[0].name, "example.com");
        assert_eq!(response.answers[0].ttl, 300);
        assert_eq!(
            response.answers[0].data.address().unwrap(),
            "93.184.216.34".parse::<IpAddr>().unwrap()
        );
        assert_eq!(response.answers[1].data.type_label(), "AAAA");
        assert!(response.recursion_available);
        assert!(!response.truncated);
    }

    #[test]
    fn parses_aliases_and_reverse_records() {
        // CNAME data is a pointer to the question name.
        let cname = [0xC0u8, 0x0C];
        let bytes = response_with(&[(TYPE_CNAME, 120, &cname)], 0, false);
        let response = parse(&bytes, 0x1234).unwrap();
        assert_eq!(
            response.answers[0].data,
            RecordData::Cname("example.com".to_string())
        );

        let reverse = response_with(&[(TYPE_PTR, 90, &cname)], 0, false);
        let parsed = parse(&reverse, 0x1234).unwrap();
        assert_eq!(
            parsed.answers[0].data,
            RecordData::Ptr("example.com".to_string())
        );
    }

    #[test]
    fn reports_nxdomain() {
        let bytes = response_with(&[], 3, false);
        let response = parse(&bytes, 0x1234).unwrap();
        assert_eq!(response.response_code, ResponseCode::NameError);
        assert_eq!(response.response_code.as_str(), "NXDOMAIN");
        assert!(response.answers.is_empty());
        assert!(!response.response_code.explanation().is_empty());
    }

    #[test]
    fn reports_truncation() {
        let bytes = response_with(&[], 0, true);
        assert!(parse(&bytes, 0x1234).unwrap().truncated);
    }

    #[test]
    fn rejects_bad_messages() {
        assert_eq!(parse(&[0u8; 4], 1), Err(ParseError::TooShort));
        let mut bytes = response_with(&[], 0, false);
        assert_eq!(
            parse(&bytes, 0x9999),
            Err(ParseError::IdMismatch {
                expected: 0x9999,
                found: 0x1234
            })
        );
        bytes[2] &= 0x7F; // clear the QR bit
        assert_eq!(parse(&bytes, 0x1234), Err(ParseError::NotAResponse));

        // Record data length past the end of the message.
        let mut truncated_record = response_with(&[(TYPE_A, 10, &[1, 2, 3, 4])], 0, false);
        let length = truncated_record.len();
        truncated_record[length - 6] = 0xFF;
        assert_eq!(
            parse(&truncated_record, 0x1234),
            Err(ParseError::TruncatedRecord)
        );
    }

    #[test]
    fn rejects_compression_loops() {
        // Header with one answer whose name points at itself.
        let mut bytes = vec![0x12, 0x34, 0x80, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        bytes.extend_from_slice(&[0xC0, 0x0C]);
        assert_eq!(parse(&bytes, 0x1234), Err(ParseError::CompressionLoop));
    }

    #[test]
    fn validates_names() {
        assert_eq!(validate_name("Example.COM.").unwrap(), "example.com");
        assert_eq!(
            validate_name("_dmarc.example.com").unwrap(),
            "_dmarc.example.com"
        );
        assert!(validate_name("").is_err());
        assert!(validate_name("a..b").is_err());
        assert!(validate_name("-bad.example").is_err());
        assert!(validate_name("bad-.example").is_err());
        assert!(validate_name("under_score.example").is_ok());
        assert!(validate_name("192.168.1.1").is_err());
        assert!(validate_name("::1").is_err());
        assert!(validate_name(&"a".repeat(64)).is_err());
        assert!(validate_name(&format!("{}.com", "a".repeat(250))).is_err());
        assert!(validate_name("space name.com").is_err());
    }

    #[test]
    fn builds_reverse_names() {
        assert_eq!(
            reverse_name("192.168.1.5".parse().unwrap()),
            "5.1.168.192.in-addr.arpa"
        );
        assert_eq!(
            reverse_name("::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
        );
    }

    #[test]
    fn response_codes_cover_the_low_nibble() {
        assert!(ResponseCode::from_code(0).is_success());
        assert_eq!(ResponseCode::from_code(5).as_str(), "REFUSED");
        assert_eq!(ResponseCode::from_code(9), ResponseCode::Other(9));
        assert_eq!(ResponseCode::from_code(0x13), ResponseCode::NameError);
    }
}
