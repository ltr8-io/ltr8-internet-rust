//! A host and an optional port: RFC 3986 sections 3.2.2 and 3.2.3's `host [":" port]`, with the
//! host as [`Host`](crate::Host) reads it.

use core::error::Error;
use core::fmt::{self, Write as _};
use core::str::FromStr;

use crate::error::{BuildError, code_enum, refusal_error};
use crate::host::{self, Host, HostReason, Read};
use crate::host_name::{Forms, HostName};
use crate::text::Stack;

/// Why a text is refused as a host and port, judged in this order: the delimiters, the host, the
/// port's characters, the port's value.
///
/// A minor version may add a reason; a caller that matches every reason keeps a default arm.
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::HostPortReason;
/// fn f(reason: HostPortReason) -> u8 {
///     match reason {
///         HostPortReason::UnclosedIpLiteral => 0,
///         HostPortReason::AfterIpLiteral => 1,
///         HostPortReason::UnbracketedIpv6 => 2,
///         HostPortReason::Host(_) => 3,
///         HostPortReason::HostTooLong => 4,
///         HostPortReason::Port => 5,
///         HostPortReason::PortRange => 6,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::HostPortReason;
/// fn f(reason: HostPortReason) -> u8 {
///     match reason {
///         HostPortReason::UnclosedIpLiteral => 0,
///         HostPortReason::AfterIpLiteral => 1,
///         HostPortReason::UnbracketedIpv6 => 2,
///         HostPortReason::Host(_) => 3,
///         HostPortReason::HostTooLong => 4,
///         HostPortReason::Port => 5,
///         HostPortReason::PortRange => 6,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostPortReason {
    /// A text beginning `[` with no `]`. The index is 0.
    UnclosedIpLiteral,
    /// Other than `:` after the first `]`. The index is that character.
    AfterIpLiteral,
    /// A text that does not begin `[` and holds a second `:`, which is an IPv6 address written
    /// without brackets. The index is the second `:`.
    UnbracketedIpv6,
    /// A host that [`Host`] refuses, an empty one among them, but for its length. The index is the
    /// host's own refusal's, counted from the text's start, and the reason is the host's.
    Host(HostReason),
    /// A host name of more than 253 octets as A-labels. It has no index.
    HostTooLong,
    /// A port holding other than an ASCII digit. The index is the first.
    Port,
    /// A port of digits above 65535. The index is its first digit.
    PortRange,
}

impl HostPortReason {
    /// The reason as the hub's suite names it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnclosedIpLiteral => "UNCLOSED_IP_LITERAL",
            Self::AfterIpLiteral => "AFTER_IP_LITERAL",
            Self::UnbracketedIpv6 => "UNBRACKETED_IPV6",
            Self::Host(_) => "HOST",
            Self::HostTooLong => "HOST_TOO_LONG",
            Self::Port => "PORT",
            Self::PortRange => "PORT_RANGE",
        }
    }
}

impl fmt::Display for HostPortReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnclosedIpLiteral => f.write_str("a bracket that is not closed"),
            Self::AfterIpLiteral => f.write_str("a character after the bracket that is no colon"),
            Self::UnbracketedIpv6 => f.write_str("an IPv6 address without brackets"),
            Self::Host(reason) => write!(f, "the host is refused: {reason}"),
            Self::HostTooLong => f.write_str("a host name of more than 253 octets as A-labels"),
            Self::Port => f.write_str("a port that holds a character that is no digit"),
            Self::PortRange => f.write_str("a port above 65535"),
        }
    }
}

code_enum! {
    /// The option that a host and port breaks, in the order in which they are judged.
    HostPortConstraint, name, "option" {
        /// The host is a name that holds an A-label or a U-label, which `allow_idn` set to
        /// `false` refuses.
        AllowIdn = "allow_idn" => "the host is a name with an A-label or a U-label",
        /// There is no port, which `allow_no_port` set to `false` refuses.
        AllowNoPort = "allow_no_port" => "there is no port",
        /// The port is below `min_port`.
        MinPort = "min_port" => "the port is below min_port",
        /// The port is above `max_port`.
        MaxPort = "max_port" => "the port is above max_port",
    }
}

refusal_error! {
    /// A text refused as a host and port, or a host and port that a parser's options refuse.
    ///
    /// A refusal holds nothing of the text. Both variants are `#[non_exhaustive]`:
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{HostPortParserError, HostPortReason};
    /// let _ = HostPortParserError::Syntax { reason: HostPortReason::Port, index: None };
    /// ```
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{HostPortConstraint, HostPortParserError};
    /// let _ = HostPortParserError::Constraint { constraint: HostPortConstraint::MinPort };
    /// ```
    ///
    /// ```
    /// use ltr8_internet::{HostPortParserError, HostPortReason};
    /// fn f(error: HostPortParserError) -> Option<(HostPortReason, Option<usize>)> {
    ///     match error {
    ///         HostPortParserError::Syntax { reason, index, .. } => Some((reason, index)),
    ///         _ => None,
    ///     }
    /// }
    /// ```
    HostPortParserError, HostPortReason, HostPortConstraint, Option<usize>,
    "The text is no host and port.",
    "The text is a host and port that the parser's options refuse."
}

/// A host and an optional port. An empty port is no port.
///
/// ```
/// use ltr8_internet::HostPort;
///
/// let host_port = HostPort::parse("[2001:db8::1]:8080")?;
/// assert_eq!(host_port.port(), Some(8080));
/// assert_eq!(host_port.to_string(), "[2001:db8::1]:8080");
/// # Ok::<(), ltr8_internet::HostPortParserError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostPort {
    host: Host,
    port: Option<u16>,
}

pub(crate) type Fault = (HostPortReason, Option<usize>);

enum Scanned {
    Name,
    Ipv4(core::net::Ipv4Addr),
    Ipv6(core::net::Ipv6Addr),
}

/// Judges the text: the delimiters first, then the host as `Host` reads it, then the port's
/// characters, then its value.
fn scan(t: &[u8], forms: &mut Forms) -> Result<(Scanned, Option<u16>), Fault> {
    let n = t.len();
    let (host_to, colon) = if t.first() == Some(&b'[') {
        let Some(close) = t.iter().position(|&c| c == b']') else {
            return Err((HostPortReason::UnclosedIpLiteral, Some(0)));
        };
        let host_to = close + 1;
        if host_to < n && t[host_to] != b':' {
            return Err((HostPortReason::AfterIpLiteral, Some(host_to)));
        }
        (host_to, (host_to < n).then_some(host_to))
    } else {
        let colon = t.iter().position(|&c| c == b':');
        if let Some(first) = colon {
            if let Some(second) = t[first + 1..].iter().position(|&c| c == b':') {
                return Err((HostPortReason::UnbracketedIpv6, Some(first + 1 + second)));
            }
        }
        (colon.unwrap_or(n), colon)
    };
    let host = match host::scan(&t[..host_to], forms) {
        Ok(Read::Name) => Scanned::Name,
        Ok(Read::Ipv4(address)) => Scanned::Ipv4(address),
        Ok(Read::Ipv6(address)) => Scanned::Ipv6(address),
        Err((HostReason::NameTooLong, index)) => return Err((HostPortReason::HostTooLong, index)),
        Err((reason, index)) => return Err((HostPortReason::Host(reason), index)),
    };
    let mut port = None;
    if let Some(colon) = colon {
        if colon + 1 < n {
            let digits = &t[colon + 1..];
            if let Some(at) = digits.iter().position(|b| !b.is_ascii_digit()) {
                return Err((HostPortReason::Port, Some(colon + 1 + at)));
            }
            // Leading zeros are read as the number, and nothing bounds them, so the value is held
            // past 65535 and no further.
            let value = digits.iter().fold(0u32, |value, &b| {
                (value * 10 + u32::from(b - b'0')).min(100_000)
            });
            match u16::try_from(value) {
                Ok(value) => port = Some(value),
                Err(_) => return Err((HostPortReason::PortRange, Some(colon + 1))),
            }
        }
    }
    Ok((host, port))
}

impl HostPort {
    /// Reads a host and port with no option: `host [":" port]`, the host as [`Host`] reads it, so
    /// that an IPv6 address is bracketed alone. An empty port is no port, and leading zeros of a
    /// port are read as the number.
    ///
    /// A text is anything that gives its bytes, and an index counts bytes.
    ///
    /// # Errors
    ///
    /// The text is no host and port, with the [`HostPortReason`] and its index.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, HostPortParserError> {
        HostPortParser::ANY.parse(text)
    }

    /// Whether the text is a host and port that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
        HostPortParser::ANY.is_valid(text)
    }

    /// A host and an optional port.
    #[must_use]
    pub const fn new(host: Host, port: Option<u16>) -> Self {
        Self { host, port }
    }

    /// The host.
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// The port, none where the text had none or an empty one.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}

impl fmt::Display for HostPort {
    /// The host's text, an IPv6 address in brackets, then `:` and the port in decimal where there
    /// is one, padded as a `String` is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A name is at most 1,012 octets as U-labels, and the rest is shorter than 60.
        let mut text = Stack::<1100>::new();
        match &self.host {
            Host::Name(name) => text.write_str(name.unicode())?,
            Host::Ipv4(address) => write!(text, "{address}")?,
            Host::Ipv6(address) => write!(text, "[{address}]")?,
        }
        if let Some(port) = self.port {
            write!(text, ":{port}")?;
        }
        f.pad(text.as_str())
    }
}

impl FromStr for HostPort {
    type Err = HostPortParserError;

    fn from_str(text: &str) -> Result<Self, HostPortParserError> {
        Self::parse(text)
    }
}

/// A reader of hosts and ports whose options decide what is admitted.
///
/// | Option | Admits |
/// |---|---|
/// | `allow_idn` | where `false`, a host that is no name holding an A-label or a U-label |
/// | `allow_no_port` | where `false`, a text with a port that is not empty |
/// | `min_port` | no port, or a port of at least this |
/// | `max_port` | no port, or a port of at most this |
///
/// Each option is unset until it is given, and a bound outside 0 to 65,535 cannot be written. The
/// options are judged once the text is a host and port, in the order of the table, and the first
/// that is broken is named. An option given at its default is held as one left out, so that two
/// parsers made of the same options, once resolved, are equal, and equal parsers answer every text
/// alike. A host is bounded by its standards, and no option limits the length of the text; the
/// port's leading zeros are bounded by nothing, and are read in time in line with their number.
///
/// ```
/// use ltr8_internet::HostPortParser;
///
/// static REGISTERED: HostPortParser =
///     match HostPortParser::builder().allow_no_port(false).min_port(1024).build() {
///         Ok(parser) => parser,
///         Err(_) => panic!("options that admit something"),
///     };
///
/// assert!(REGISTERED.is_valid("example.com:8080"));
/// assert!(!REGISTERED.is_valid("example.com:80"));
/// assert!(!REGISTERED.is_valid("example.com"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostPortParser {
    allow_idn: Option<bool>,
    allow_no_port: Option<bool>,
    min_port: Option<u16>,
    max_port: Option<u16>,
}

/// The options of a [`HostPortParser`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct HostPortParserBuilder {
    parser: HostPortParser,
}

impl HostPortParser {
    /// The parser with no option set: any host and port. It is what [`HostPort::parse`] reads with.
    pub const ANY: Self = Self {
        allow_idn: None,
        allow_no_port: None,
        min_port: None,
        max_port: None,
    };

    /// Begins a parser whose options are set one at a time.
    pub const fn builder() -> HostPortParserBuilder {
        HostPortParserBuilder { parser: Self::ANY }
    }

    /// Reads the text to a host and port.
    ///
    /// # Errors
    ///
    /// The text is no host and port, or it is one that the options refuse.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &T,
    ) -> Result<HostPort, HostPortParserError> {
        let mut forms = Forms::new();
        let (host, port) = self.read(text.as_ref(), &mut forms)?;
        let host = match host {
            Scanned::Name => Host::Name(HostName::from_forms(&forms)),
            Scanned::Ipv4(address) => Host::Ipv4(address),
            Scanned::Ipv6(address) => Host::Ipv6(address),
        };
        Ok(HostPort { host, port })
    }

    /// Whether the text is one that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.read(text.as_ref(), &mut Forms::new()).is_ok()
    }

    fn read(
        &self,
        t: &[u8],
        forms: &mut Forms,
    ) -> Result<(Scanned, Option<u16>), HostPortParserError> {
        let (host, port) = scan(t, forms)
            .map_err(|(reason, index)| HostPortParserError::Syntax { reason, index })?;
        let named = matches!(host, Scanned::Name);
        match self.judge(named && forms.internationalized, port) {
            Some(constraint) => Err(HostPortParserError::Constraint {
                constraint,
                bound: None,
            }),
            None => Ok((host, port)),
        }
    }

    fn judge(&self, internationalized: bool, port: Option<u16>) -> Option<HostPortConstraint> {
        if self.allow_idn == Some(false) && internationalized {
            return Some(HostPortConstraint::AllowIdn);
        }
        if self.allow_no_port == Some(false) && port.is_none() {
            return Some(HostPortConstraint::AllowNoPort);
        }
        if let Some(port) = port {
            if self.min_port.is_some_and(|least| port < least) {
                return Some(HostPortConstraint::MinPort);
            }
            if self.max_port.is_some_and(|most| port > most) {
                return Some(HostPortConstraint::MaxPort);
            }
        }
        None
    }

    /// The option that a host and port breaks, or none.
    #[must_use]
    pub fn violation(&self, host_port: &HostPort) -> Option<HostPortConstraint> {
        let internationalized = match &host_port.host {
            Host::Name(name) => name.is_internationalized(),
            _ => false,
        };
        self.judge(internationalized, host_port.port)
    }
}

impl HostPortParserBuilder {
    /// Where `false`, admits only a host that is an address, or a name with no A-label and no
    /// U-label. Where `true`, or not set, admits any host.
    pub const fn allow_idn(mut self, allow: bool) -> Self {
        self.parser.allow_idn = Some(allow);
        self
    }

    /// Where `false`, admits only a text that holds a port. Where `true`, or not set, a text with
    /// no port is admitted too. A `:` with no digit after it holds no port.
    pub const fn allow_no_port(mut self, allow: bool) -> Self {
        self.parser.allow_no_port = Some(allow);
        self
    }

    /// Admits no port, or a port of at least this.
    pub const fn min_port(mut self, port: u16) -> Self {
        self.parser.min_port = Some(port);
        self
    }

    /// Admits no port, or a port of at most this.
    pub const fn max_port(mut self, port: u16) -> Self {
        self.parser.max_port = Some(port);
        self
    }

    /// Makes the parser. An option given as its default is held as one left out.
    ///
    /// # Errors
    ///
    /// `min_port` is above `max_port`, which admits no port.
    pub const fn build(self) -> Result<HostPortParser, BuildError> {
        let parser = self.parser;
        if let (Some(least), Some(most)) = (parser.min_port, parser.max_port) {
            if least > most {
                return Err(BuildError("min_port is above max_port"));
            }
        }
        Ok(HostPortParser {
            allow_idn: match parser.allow_idn {
                Some(false) => Some(false),
                _ => None,
            },
            allow_no_port: match parser.allow_no_port {
                Some(false) => Some(false),
                _ => None,
            },
            min_port: match parser.min_port {
                Some(0) => None,
                other => other,
            },
            max_port: match parser.max_port {
                Some(u16::MAX) => None,
                other => other,
            },
        })
    }
}
