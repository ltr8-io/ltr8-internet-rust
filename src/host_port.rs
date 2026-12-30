//! A host and an optional port: RFC 3986 sections 3.2.2 and 3.2.3's `host [":" port]`, with the
//! host as [`Host`](crate::Host) reads it.

use alloc::string::String;
use core::error::Error;
use core::fmt::{self, Write as _};
use core::str::FromStr;

use crate::address::{append_address, judged_str};
use crate::error::{BuildError, at, code_enum};
use crate::host::{self, Host, HostParts, HostReason, Read, append_host, host_of, judge_name};
use crate::host_name::Forms;
use crate::sink::Sink;
use crate::text::Stack;

/// Why a text is refused as a host and port, judged in this order: the delimiters, the host, under
/// `refuse_no_port` a port's absence, the port's characters, the port's value.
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
///         HostPortReason::MissingPort => 5,
///         HostPortReason::Port => 6,
///         HostPortReason::PortRange => 7,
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
///         HostPortReason::MissingPort => 5,
///         HostPortReason::Port => 6,
///         HostPortReason::PortRange => 7,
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
    /// A host that [`Host`] refuses, an empty one among them, but for its length, or under
    /// `refuse_idn` a name with an internationalized label. The index is the host's own refusal's,
    /// counted from the text's start, and the reason is the host's:
    /// [`HostReason::InternationalizedLabel`], at the label's start, where `refuse_idn` refuses it.
    Host(HostReason),
    /// A host name of more than 253 octets as A-labels. It has no index.
    HostTooLong,
    /// Under `refuse_no_port`, no `:` after the host, or nothing after the `:`. The index is the
    /// text's length.
    MissingPort,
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
            Self::MissingPort => "MISSING_PORT",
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
            Self::MissingPort => f.write_str("no port, which the refuse_no_port option refuses"),
            Self::Port => f.write_str("a port that holds a character that is no digit"),
            Self::PortRange => f.write_str("a port above 65535"),
        }
    }
}

code_enum! {
    /// The bound that a host and port's port breaks, in the order in which they are judged.
    HostPortConstraint, name, "option" {
        /// The port is below `min_port`.
        MinPort = "min_port" => "the port is below min_port",
        /// The port is above `max_port`.
        MaxPort = "max_port" => "the port is above max_port",
    }
}

/// A text refused as a host and port, or a host and port that a format's options refuse: what
/// every read and write of a [`HostPortFormat`] answers when it refuses.
///
/// It holds nothing of the text, so it is safe to log: a reason and an index, or which bound and
/// the bound. Every variant is `#[non_exhaustive]`, so that a member can be added to
/// it, and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{HostPortParserError, HostPortReason};
/// let _ = HostPortParserError::Syntax { reason: HostPortReason::Port, index: None };
/// ```
///
/// ```compile_fail,E0639
/// use ltr8_internet::{HostPortConstraint, HostPortParserError};
/// let _ = HostPortParserError::Bound { constraint: HostPortConstraint::MinPort, bound: 1 };
/// ```
///
/// ```
/// use ltr8_internet::{HostPortParserError, HostPortReason};
/// fn f(error: HostPortParserError) -> Option<(HostPortReason, Option<usize>)> {
///     match error {
///         HostPortParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         HostPortParserError::Bound { .. } => None,
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{HostPortParserError, HostPortReason};
/// fn f(error: HostPortParserError) -> Option<(HostPortReason, Option<usize>)> {
///     match error {
///         HostPortParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         HostPortParserError::Bound { .. } => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostPortParserError {
    /// The text is no host and port, or one that `refuse_idn` or `refuse_no_port` refuses.
    ///
    /// A read gives it, and a write of a text (`write_str`) or of a name's parts, which judges the
    /// text as a read does. A write of a host and port gives it where `refuse_idn` or
    /// `refuse_no_port` refuses the value, as the read of the text it would have appended would,
    /// with the index into that text.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: HostPortReason,
        /// Where, in bytes from the start of the text given. `HOST_TOO_LONG` has none. A write is
        /// refused as the read of the text it would have appended, and the index is into that
        /// text.
        index: Option<usize>,
    },
    /// The port is outside a bound of the format: `min_port` or `max_port`.
    #[non_exhaustive]
    Bound {
        /// Which bound: [`HostPortConstraint::MinPort`] or [`HostPortConstraint::MaxPort`].
        constraint: HostPortConstraint,
        /// The format's bound: its figure, and nothing of the text.
        bound: u16,
    },
}

impl fmt::Display for HostPortParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::Bound { constraint, .. } => {
                write!(f, "the {} option refuses it", constraint.name())
            }
        }
    }
}

impl Error for HostPortParserError {}

/// A host and an optional port. An empty port is no port.
///
/// ```
/// use ltr8_internet::HostPortFormat;
///
/// let host_port = HostPortFormat::STANDARD.read("[2001:db8::1]:8080")?;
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

/// Judges the text: the delimiters first, then the host as `Host` reads it, a name under
/// `refuse_idn`, then under `refuse_no_port` whether there is a port, then the port's characters,
/// then its value. It answers what the host is, where it ends, and the port.
fn scan(
    t: &[u8],
    forms: &mut Forms,
    refuse_idn: bool,
    refuse_no_port: bool,
) -> Result<(Read, usize, Option<u16>), Fault> {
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
    let host = host::scan(&t[..host_to], forms, refuse_idn)
        .map_err(|(reason, index)| host_reason(reason, index))?;
    if refuse_no_port && colon.is_none_or(|colon| colon + 1 == n) {
        return Err((HostPortReason::MissingPort, Some(n)));
    }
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
    Ok((host, host_to, port))
}

impl HostPort {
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

    /// [`HostPortFormat::STANDARD`]'s read.
    fn from_str(text: &str) -> Result<Self, HostPortParserError> {
        HostPortFormat::STANDARD.read(text)
    }
}

/// Why a text or a value is refused, before the error is made.
enum Judged {
    Syntax(Fault),
    Bound(HostPortConstraint, u16),
}

/// Reads and writes a host and an optional port, under options that decide what is read and
/// admitted: one value for both directions.
///
/// | Option | Refuses or admits |
/// |---|---|
/// | `refuse_idn` | where `true`, refuses a host that is a name with an A-label or a U-label |
/// | `refuse_no_port` | where `true`, refuses a text with no port, or an empty one |
/// | `min_port` | admits no port, or a port of at least this |
/// | `max_port` | admits no port, or a port of at most this |
///
/// It reads RFC 3986's `host [":" port]`, the host as [`HostFormat`](crate::HostFormat) reads it,
/// so that an IPv6 address is bracketed alone. An empty port is no port, and leading zeros of a
/// port are read as the number. Each option is unset until it is given, and a bound outside 0 to
/// 65,535 cannot be written.
///
/// `refuse_idn` and `refuse_no_port` narrow what the grammar reads, and break no constraint: each
/// is a [`HostPortParserError::Syntax`] in its place in the reasons' order. Under `refuse_idn` the
/// host is read as a host name's format with the option reads it, and its
/// [`HostReason::InternationalizedLabel`] is [`HostPortReason::Host`] at the label's start. Under
/// `refuse_no_port` a text with no `:` after the host, or nothing after it, is
/// [`HostPortReason::MissingPort`] at the text's length, once the host is read and before the
/// port's characters. The bounds are judged once the text is a host and port, `min_port` first,
/// and the first that is broken is named, as [`HostPortParserError::Bound`]. An option given at its
/// default is held as one left out, so that two formats made of the same options, once resolved,
/// are equal, and equal formats answer every text alike. A host is bounded by its standards, and no
/// option limits the length of the text; the port's leading zeros are bounded by nothing, and are
/// read in time in line with their number.
///
/// A write spells a host and port as `Display` does: the host's text, an IPv6 address in brackets,
/// then `:` and the port in its fewest digits where there is one. It is refused as a read of that
/// text is, in the same order, with the same reason and the same index into that text. Every
/// host and port of the options has a text: an `Ipv6Addr` holds no scope, and a `u16` no port past
/// 65,535.
///
/// ```
/// use ltr8_internet::{HostPortFormat, HostPortParserError, HostPortReason};
///
/// static REGISTERED: HostPortFormat =
///     match HostPortFormat::builder().refuse_no_port(true).min_port(1024).build() {
///         Ok(format) => format,
///         Err(_) => panic!("options that admit something"),
///     };
///
/// assert!(REGISTERED.is_valid("example.com:8080"));
/// assert!(!REGISTERED.is_valid("example.com:80"));
/// assert!(matches!(
///     REGISTERED.read("example.com"),
///     Err(HostPortParserError::Syntax {
///         reason: HostPortReason::MissingPort,
///         index: Some(11),
///         ..
///     }),
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostPortFormat {
    refuse_idn: bool,
    refuse_no_port: bool,
    min_port: Option<u16>,
    max_port: Option<u16>,
}

/// The options of a [`HostPortFormat`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct HostPortFormatBuilder {
    refuse_idn: bool,
    refuse_no_port: bool,
    min_port: Option<u16>,
    max_port: Option<u16>,
}

impl HostPortFormat {
    /// The format with no option set: any host and port.
    pub const STANDARD: Self = Self {
        refuse_idn: false,
        refuse_no_port: false,
        min_port: None,
        max_port: None,
    };

    /// Begins a format whose options are set one at a time.
    pub const fn builder() -> HostPortFormatBuilder {
        HostPortFormatBuilder {
            refuse_idn: false,
            refuse_no_port: false,
            min_port: None,
            max_port: None,
        }
    }

    /// Whether a host that is a name with an A-label or a U-label is refused: `false` where
    /// `refuse_idn` is not set.
    #[must_use]
    pub const fn refuse_idn(&self) -> bool {
        self.refuse_idn
    }

    /// Whether a text with no port is refused: `false` where `refuse_no_port` is not set.
    #[must_use]
    pub const fn refuse_no_port(&self) -> bool {
        self.refuse_no_port
    }

    /// The least port the format admits, in force: 0 where `min_port` is not set.
    #[must_use]
    pub const fn min_port(&self) -> u16 {
        match self.min_port {
            Some(port) => port,
            None => 0,
        }
    }

    /// The greatest port the format admits, in force: 65,535 where `max_port` is not set.
    #[must_use]
    pub const fn max_port(&self) -> u16 {
        match self.max_port {
            Some(port) => port,
            None => u16::MAX,
        }
    }

    /// The refusal of a write of a host of this kind and the port, in the order a read of the text
    /// written gives it: `refuse_idn`, then `refuse_no_port`, then the bounds. A reason holds no
    /// index here; [`placed`] gives it the index into the text the write would have appended.
    fn held(&self, internationalized: bool, port: Option<u16>) -> Result<(), Judged> {
        if internationalized && self.refuse_idn {
            return Err(Judged::Syntax((
                HostPortReason::Host(HostReason::InternationalizedLabel),
                None,
            )));
        }
        self.held_port(port)
    }

    /// The refusal of a port of a host read or written: under `refuse_no_port` its absence, then the
    /// bounds. A text's read finds the absence first, at its index, and a write's reason is given
    /// its index by [`placed`].
    fn held_port(&self, port: Option<u16>) -> Result<(), Judged> {
        let Some(port) = port else {
            return if self.refuse_no_port {
                Err(Judged::Syntax((HostPortReason::MissingPort, None)))
            } else {
                Ok(())
            };
        };
        if let Some(least) = self.min_port.filter(|&least| port < least) {
            return Err(Judged::Bound(HostPortConstraint::MinPort, least));
        }
        if let Some(most) = self.max_port.filter(|&most| port > most) {
            return Err(Judged::Bound(HostPortConstraint::MaxPort, most));
        }
        Ok(())
    }

    fn judge(&self, t: &[u8], forms: &mut Forms) -> Result<(Read, usize, Option<u16>), Judged> {
        let (host, host_to, port) =
            scan(t, forms, self.refuse_idn, self.refuse_no_port).map_err(Judged::Syntax)?;
        self.held_port(port)?;
        Ok((host, host_to, port))
    }

    fn error(judged: Judged) -> HostPortParserError {
        match judged {
            Judged::Syntax((reason, index)) => HostPortParserError::Syntax { reason, index },
            Judged::Bound(constraint, bound) => HostPortParserError::Bound { constraint, bound },
        }
    }

    /// Reads the text to a host and port.
    ///
    /// A text is anything that gives its bytes, and an index counts bytes from the start of the
    /// text given, a slice of a larger one among them.
    ///
    /// # Errors
    ///
    /// The text is no host and port, with the [`HostPortReason`] and its index, a text that
    /// `refuse_idn` or `refuse_no_port` refuses among them, or it is one that a bound refuses.
    pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<HostPort, HostPortParserError> {
        let mut forms = Forms::new();
        let (host, _, port) = self.judge(text.as_ref(), &mut forms).map_err(Self::error)?;
        Ok(HostPort {
            host: host_of(host, &forms),
            port,
        })
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<HostPort> {
        let mut forms = Forms::new();
        let (host, _, port) = self.judge(text.as_ref(), &mut forms).ok()?;
        Some(HostPort {
            host: host_of(host, &forms),
            port,
        })
    }

    /// Reads the text and answers it as it was given, borrowed: a text that
    /// [`read`](Self::read) reads, refused where `read` refuses it, with the same error.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_str<'t, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
    ) -> Result<&'t str, HostPortParserError> {
        let text = text.as_ref();
        self.judge(text, &mut Forms::new()).map_err(Self::error)?;
        Ok(judged_str(text))
    }

    /// What [`read_str`](Self::read_str) answers, or `None` where it refuses.
    #[must_use]
    pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
        let text = text.as_ref();
        self.judge(text, &mut Forms::new()).ok()?;
        Some(judged_str(text))
    }

    /// Reads the text and answers what the caller's function makes of the host's
    /// [`HostParts`], a name's text being the host's own part of the text, and the port. The
    /// function is called once, after the text is judged by every option, and never for a text
    /// refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(HostParts<'t>, Option<u16>) -> V,
    ) -> Result<V, HostPortParserError> {
        let text = text.as_ref();
        let mut forms = Forms::new();
        let (host, host_to, port) = self.judge(text, &mut forms).map_err(Self::error)?;
        Ok(value(HostParts::of(&host, &text[..host_to], &forms), port))
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls the
    /// function only for a text it reads.
    pub fn try_read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(HostParts<'t>, Option<u16>) -> V,
    ) -> Option<V> {
        let text = text.as_ref();
        let mut forms = Forms::new();
        let (host, host_to, port) = self.judge(text, &mut forms).ok()?;
        Some(value(HostParts::of(&host, &text[..host_to], &forms), port))
    }

    /// Whether [`read`](Self::read) reads the text. It makes no error, and allocates nothing for a
    /// name whose labels NFC's quick check settles, as
    /// [`HostNameFormat`](crate::HostNameFormat) says under Allocation.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.judge(text.as_ref(), &mut Forms::new()).is_ok()
    }

    /// Appends the host and port as `Display` spells it, which the format's [`read`](Self::read)
    /// gives back as an equal host and port.
    ///
    /// # Errors
    ///
    /// The options refuse it, as a read of its text refuses it: under `refuse_idn` a host that is a
    /// name with an internationalized label, [`HostPortReason::Host`] of
    /// [`HostReason::InternationalizedLabel`], then under `refuse_no_port` no port,
    /// [`HostPortReason::MissingPort`]; then a bound. Each reason has the index the read of the
    /// text the write would have appended gives, into that text: the first internationalized
    /// label's start in the name's U-labels, and the text's length for `MissingPort`, so
    /// `example.com` with no port is `MissingPort` at 11. Nothing is appended.
    pub fn write<S: Sink>(
        &self,
        sink: &mut S,
        host_port: &HostPort,
    ) -> Result<(), HostPortParserError> {
        let internationalized =
            matches!(&host_port.host, Host::Name(name) if name.is_internationalized());
        self.held(internationalized, host_port.port)
            .map_err(|judged| {
                self.placed(judged, |text| {
                    append_host(text, &host_port.host, true);
                    append_port(text, host_port.port);
                })
            })
            .map_err(Self::error)?;
        append_host(sink, &host_port.host, true);
        append_port(sink, host_port.port);
        Ok(())
    }

    /// Appends the host and port of these parts, so that what [`read_value`](Self::read_value)
    /// hands goes both ways: the text appended reads back to an equal host and port. An address
    /// and the port are spelled as [`write`](Self::write) spells them. A name's text is judged as a
    /// host name and appended as given, and not in the U-label form that `write` appends:
    /// `Example.COM` and port 80 are appended as `Example.COM:80`, where `write` of the host and
    /// port read from it appends `example.com:80`. Its `idn` is not read, and the options judge
    /// what the text says.
    ///
    /// # Errors
    ///
    /// A name's text is no host name, or one that `refuse_idn` refuses, with the host's reason and
    /// its index into the text; then those of [`write`](Self::write) of the port, `MissingPort` at
    /// the length of the host's text appended. Each index is into the text the write would have
    /// appended. Nothing is appended.
    pub fn write_parts<S: Sink>(
        &self,
        sink: &mut S,
        host: HostParts<'_>,
        port: Option<u16>,
    ) -> Result<(), HostPortParserError> {
        if let HostParts::Name { text, .. } = host {
            judge_name(text, self.refuse_idn).map_err(|(reason, index)| {
                Self::error(Judged::Syntax(host_reason(reason, index)))
            })?;
        }
        self.held_port(port)
            .map_err(|judged| self.placed(judged, |text| append_parts(text, host)))
            .map_err(Self::error)?;
        append_parts(sink, host);
        append_port(sink, port);
        Ok(())
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged under every option.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text. Nothing is appended.
    pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), HostPortParserError> {
        self.judge(text.as_bytes(), &mut Forms::new())
            .map_err(Self::error)?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the host and port. It spells nothing and allocates
    /// nothing.
    #[must_use]
    pub fn is_writable(&self, host_port: &HostPort) -> bool {
        let internationalized =
            matches!(&host_port.host, Host::Name(name) if name.is_internationalized());
        self.held(internationalized, host_port.port).is_ok()
    }

    /// Whether [`write_parts`](Self::write_parts) writes the host and port of these parts.
    #[must_use]
    pub fn is_writable_parts(&self, host: HostParts<'_>, port: Option<u16>) -> bool {
        if let HostParts::Name { text, .. } = host {
            if judge_name(text, self.refuse_idn).is_err() {
                return false;
            }
        }
        self.held_port(port).is_ok()
    }

    /// Whether [`write_str`](Self::write_str) writes the text, which is where
    /// [`is_valid`](Self::is_valid) is true.
    #[must_use]
    pub fn is_writable_str(&self, text: &str) -> bool {
        self.is_valid(text)
    }
}

impl HostPortFormat {
    /// A write's refusal for a reason, as the read of the text the write would have appended gives
    /// it, with the read's index into that text; a bound is kept as it is. The text is spelled only
    /// for a refusal.
    fn placed(&self, judged: Judged, spell: impl FnOnce(&mut String)) -> Judged {
        let Judged::Syntax(fault) = judged else {
            return judged;
        };
        let mut text = String::new();
        spell(&mut text);
        match self.judge(text.as_bytes(), &mut Forms::new()) {
            Err(read) => read,
            // No host and port that `held` refuses reads under the same options; the reason is kept.
            Ok(_) => Judged::Syntax(fault),
        }
    }
}

/// Appends a host of these parts as [`HostPortFormat::write_parts`] does.
fn append_parts<S: Sink>(sink: &mut S, host: HostParts<'_>) {
    match host {
        HostParts::Name { text, .. } => sink.append(text),
        HostParts::Ipv4(bits) => append_address(sink, core::net::Ipv4Addr::from(bits)),
        HostParts::Ipv6(bits) => {
            sink.append_ascii(b'[');
            append_address(sink, core::net::Ipv6Addr::from(bits));
            sink.append_ascii(b']');
        }
    }
}

/// A host's refusal as a host and port's, as a read of the text gives it.
fn host_reason(reason: HostReason, index: Option<usize>) -> Fault {
    match reason {
        HostReason::NameTooLong => (HostPortReason::HostTooLong, index),
        reason => (HostPortReason::Host(reason), index),
    }
}

/// Appends `:` and the port in its fewest digits, where there is one.
fn append_port<S: Sink>(sink: &mut S, port: Option<u16>) {
    if let Some(port) = port {
        let mut digits = Stack::<6>::new();
        let _ = write!(digits, ":{port}");
        sink.append(digits.as_str());
    }
}

impl Default for HostPortFormat {
    /// [`HostPortFormat::STANDARD`].
    fn default() -> Self {
        Self::STANDARD
    }
}

impl HostPortFormatBuilder {
    /// Where `true`, refuses a host that is a name with an A-label or a U-label, reading only an
    /// address or a name of ASCII labels that are no A-labels. Where `false`, or not set, reads any
    /// host.
    pub const fn refuse_idn(mut self, refuse: bool) -> Self {
        self.refuse_idn = refuse;
        self
    }

    /// Where `true`, refuses a text that holds no port. A `:` with no digit after it holds no port.
    /// Where `false`, or not set, a text with no port is read too.
    pub const fn refuse_no_port(mut self, refuse: bool) -> Self {
        self.refuse_no_port = refuse;
        self
    }

    /// Admits no port, or a port of at least this.
    pub const fn min_port(mut self, port: u16) -> Self {
        self.min_port = Some(port);
        self
    }

    /// Admits no port, or a port of at most this.
    pub const fn max_port(mut self, port: u16) -> Self {
        self.max_port = Some(port);
        self
    }

    /// Makes the format. An option given as its default is held as one left out.
    ///
    /// # Errors
    ///
    /// `min_port` is above `max_port`, which admits no port.
    pub const fn build(self) -> Result<HostPortFormat, BuildError> {
        if let (Some(least), Some(most)) = (self.min_port, self.max_port) {
            if least > most {
                return Err(BuildError("min_port is above max_port"));
            }
        }
        Ok(HostPortFormat {
            refuse_idn: self.refuse_idn,
            refuse_no_port: self.refuse_no_port,
            min_port: match self.min_port {
                Some(0) => None,
                other => other,
            },
            max_port: match self.max_port {
                Some(u16::MAX) => None,
                other => other,
            },
        })
    }
}
