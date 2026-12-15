//! A host as RFC 3987's `ihost` writes it, with a DNS name: a host name, a dotted quad or an IPv6
//! address. The address is the host's type, `core::net`'s.

use core::error::Error;
use core::fmt::{self, Write as _};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use crate::address::{scan_ipv4, scan_ipv6};
use crate::error::{at, code_enum};
use crate::host_name::{self, Forms, HostName};
use crate::text::Stack;

code_enum! {
    /// Why a text is refused as a host: a host name's reasons, and three of a host's own. A reason
    /// that a host name has means the same here, with the index counted from the host's start.
    HostReason, code, "reason" {
        /// A `%` in a text read as an IPv6 address. The index is the first `%`.
        ZoneIdentifier = "ZONE_IDENTIFIER" => "a zone identifier",
        /// A text that begins `[` or holds `:` and is no IPv6 address, bracketed or bare. The index
        /// is the address's own refusal's, and with brackets, where the address reads, the
        /// character after the first `]`, or the text's length where there is none.
        NotIpv6 = "NOT_IPV6" => "a text that is no IPv6 address",
        /// Digits and dots that are no IPv4 address. The index is the address's own refusal's.
        NotIpv4 = "NOT_IPV4" => "digits and dots that are no IPv4 address",
        /// The text is empty. The index is 0.
        Empty = "EMPTY" => "the name is empty",
        /// A `%`. The index is the first.
        PercentEncoded = "PERCENT_ENCODED" => "a percent sign",
        /// The text ends in `.`. The index is that `.`.
        TrailingDot = "TRAILING_DOT" => "a trailing dot",
        /// Two dots together, or a leading one. The index is the empty label's place.
        EmptyLabel = "EMPTY_LABEL" => "an empty label",
        /// A label beginning `xn--` that is no A-label. The index is the label's start.
        NotAnALabel = "NOT_AN_A_LABEL" => "a label that begins xn-- and is no A-label",
        /// In a label of ASCII, other than a letter, a digit or a hyphen. The index is that
        /// character.
        LabelCharacter = "LABEL_CHARACTER" => "a character that no label of ASCII holds",
        /// A label that begins or ends with a hyphen. The index is that hyphen.
        LabelHyphen = "LABEL_HYPHEN" => "a label that begins or ends with a hyphen",
        /// `--` in a label's third and fourth places. The index is the third place.
        ReservedHyphens = "RESERVED_HYPHENS" => "hyphens in the third and fourth places",
        /// A U-label that is not in NFC. The index is the label's start.
        NotNfc = "NOT_NFC" => "a label that is not in NFC",
        /// A U-label that begins with a mark. The index is the label's start.
        LeadingCombiningMark = "LEADING_COMBINING_MARK" => "a label that begins with a mark",
        /// A code point that RFC 5892 does not permit where it stands. The index is that code
        /// point.
        CharacterNotPermitted = "CHARACTER_NOT_PERMITTED"
            => "a character that IDNA2008 does not permit here",
        /// A label of more than 63 octets as an A-label. The index is the label's start.
        LabelTooLong = "LABEL_TOO_LONG" => "a label of more than 63 octets as an A-label",
        /// The last label, as a U-label, begins with a decimal digit. The index is its start.
        LastLabelDigit = "LAST_LABEL_DIGIT" => "a last label that begins with a digit",
        /// A name that holds right-to-left text and a label that breaks RFC 5893's rule. The index
        /// is the first such label's start.
        BidiRule = "BIDI_RULE" => "a label that breaks the Bidi rule",
        /// A name of more than 253 octets as A-labels. It has no index.
        NameTooLong = "NAME_TOO_LONG" => "a name of more than 253 octets as A-labels",
    }
}

impl From<host_name::HostNameReason> for HostReason {
    fn from(reason: host_name::HostNameReason) -> Self {
        use host_name::HostNameReason as N;
        match reason {
            N::Empty => Self::Empty,
            N::PercentEncoded => Self::PercentEncoded,
            N::TrailingDot => Self::TrailingDot,
            N::EmptyLabel => Self::EmptyLabel,
            N::NotAnALabel => Self::NotAnALabel,
            N::LabelCharacter => Self::LabelCharacter,
            N::LabelHyphen => Self::LabelHyphen,
            N::ReservedHyphens => Self::ReservedHyphens,
            N::NotNfc => Self::NotNfc,
            N::LeadingCombiningMark => Self::LeadingCombiningMark,
            N::CharacterNotPermitted => Self::CharacterNotPermitted,
            N::LabelTooLong => Self::LabelTooLong,
            N::LastLabelDigit => Self::LastLabelDigit,
            N::BidiRule => Self::BidiRule,
            N::NameTooLong => Self::NameTooLong,
        }
    }
}

/// A text refused as a host.
///
/// The variant is `#[non_exhaustive]`, so that a member can be added to it and another variant to
/// the enum, and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{HostError, HostReason};
/// let _ = HostError::Syntax { reason: HostReason::Empty, index: None };
/// ```
///
/// ```
/// use ltr8_internet::{HostError, HostReason};
/// fn f(error: HostError) -> Option<(HostReason, Option<usize>)> {
///     match error {
///         HostError::Syntax { reason, index, .. } => Some((reason, index)),
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{HostError, HostReason};
/// fn f(error: HostError) -> (HostReason, Option<usize>) {
///     match error {
///         HostError::Syntax { reason, index, .. } => (reason, index),
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostError {
    /// The text is no host.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: HostReason,
        /// Where, in bytes from the start of what was read. `NAME_TOO_LONG` has none.
        index: Option<usize>,
    },
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
        }
    }
}

impl Error for HostError {}

/// A host: a name, an IPv4 address or an IPv6 address.
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::Host;
/// fn f(host: &Host) -> u8 {
///     match host {
///         Host::Name(_) => 0,
///         Host::Ipv4(_) => 1,
///         Host::Ipv6(_) => 2,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::Host;
/// fn f(host: &Host) -> u8 {
///     match host {
///         Host::Name(_) => 0,
///         Host::Ipv4(_) => 1,
///         Host::Ipv6(_) => 2,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Host {
    /// A host name.
    Name(HostName),
    /// An IPv4 address, as a dotted quad.
    Ipv4(Ipv4Addr),
    /// An IPv6 address, bracketed or bare.
    Ipv6(Ipv6Addr),
}

/// What a text is read as, before a name is kept.
pub(crate) enum Read {
    Name,
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

pub(crate) type Fault = (HostReason, Option<usize>);

/// Judges the text as a host. A name's two forms are written into `forms`.
pub(crate) fn scan(t: &[u8], forms: &mut Forms) -> Result<Read, Fault> {
    let fault = |reason, index| (reason, Some(index));
    if t.first() == Some(&b'[') || t.contains(&b':') {
        if let Some(percent) = t.iter().position(|&c| c == b'%') {
            return Err(fault(HostReason::ZoneIdentifier, percent));
        }
        if t[0] != b'[' {
            return match scan_ipv6(t, 0, t.len()) {
                Ok(octets) => Ok(Read::Ipv6(Ipv6Addr::from(octets))),
                Err((_, index)) => Err(fault(HostReason::NotIpv6, index)),
            };
        }
        if t[t.len() - 1] == b']' {
            if let Ok(octets) = scan_ipv6(t, 1, t.len() - 1) {
                return Ok(Read::Ipv6(Ipv6Addr::from(octets)));
            }
        }
        let close = t.iter().position(|&c| c == b']');
        return match scan_ipv6(t, 1, close.unwrap_or(t.len())) {
            Err((_, index)) => Err(fault(HostReason::NotIpv6, index)),
            Ok(_) => Err(fault(
                HostReason::NotIpv6,
                close.map_or(t.len(), |at| at + 1),
            )),
        };
    }
    let mut octets = [0u8; 4];
    let quad = scan_ipv4(t, 0, t.len(), 0, &mut octets);
    if let Ok(()) = quad {
        return Ok(Read::Ipv4(Ipv4Addr::from(octets)));
    }
    if !t.is_empty() && t.iter().all(|&c| c == b'.' || c.is_ascii_digit()) {
        let index = quad.err().map_or(0, |(_, index)| index);
        return Err(fault(HostReason::NotIpv4, index));
    }
    host_name::scan(t, forms)
        .map(|()| Read::Name)
        .map_err(|(reason, index)| (reason.into(), index))
}

impl Host {
    /// Reads a host: a text that begins `[` or holds `:` is an IPv6 address, bracketed or bare;
    /// otherwise an IPv4 address; otherwise, where it is digits and dots, it is refused as no
    /// IPv4 address; otherwise a host name. A zone identifier is refused.
    ///
    /// A text is anything that gives its bytes, and an index counts bytes.
    ///
    /// # Errors
    ///
    /// The text is no host, with the [`HostReason`] and its index.
    ///
    /// ```
    /// use ltr8_internet::Host;
    ///
    /// assert!(matches!(Host::parse("[2001:db8::1]")?, Host::Ipv6(_)));
    /// assert!(matches!(Host::parse("192.0.2.1")?, Host::Ipv4(_)));
    /// assert!(matches!(Host::parse("example.com")?, Host::Name(_)));
    /// # Ok::<(), ltr8_internet::HostError>(())
    /// ```
    pub fn parse<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, HostError> {
        let mut forms = Forms::new();
        match scan(text.as_ref(), &mut forms) {
            Ok(Read::Name) => Ok(Self::Name(HostName::from_forms(&forms))),
            Ok(Read::Ipv4(address)) => Ok(Self::Ipv4(address)),
            Ok(Read::Ipv6(address)) => Ok(Self::Ipv6(address)),
            Err((reason, index)) => Err(HostError::Syntax { reason, index }),
        }
    }

    /// Whether the text is a host that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
        scan(text.as_ref(), &mut Forms::new()).is_ok()
    }
}

impl fmt::Display for Host {
    /// The name's U-label form or the address's text, with no brackets, padded as a `String` is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.pad(name.unicode()),
            Self::Ipv4(address) => {
                let mut text = Stack::<15>::new();
                write!(text, "{address}")?;
                f.pad(text.as_str())
            }
            Self::Ipv6(address) => {
                let mut text = Stack::<45>::new();
                write!(text, "{address}")?;
                f.pad(text.as_str())
            }
        }
    }
}

impl FromStr for Host {
    type Err = HostError;

    fn from_str(text: &str) -> Result<Self, HostError> {
        Self::parse(text)
    }
}
