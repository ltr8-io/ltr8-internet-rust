//! A host as RFC 3987's `ihost` writes it, with a DNS name: a host name, a dotted quad or an IPv6
//! address. The address is the host's type, `core::net`'s.

use core::error::Error;
use core::fmt::{self, Write as _};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use crate::address::{append_address, judged_str, scan_ipv4, scan_ipv6};
use crate::error::{at, code_enum};
use crate::host_name::{self, Forms, HostName};
use crate::sink::Sink;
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
        /// A label that begins `xn--` in any case, or holds a character beyond ASCII, which a
        /// [`HostPortFormat`](crate::HostPortFormat)'s `refuse_idn` refuses: the reason that its
        /// `HOST` carries. A [`HostFormat`] has no option, and never gives it. The index is the
        /// label's start.
        InternationalizedLabel = "INTERNATIONALIZED_LABEL"
            => "an internationalized label, which the refuse_idn option refuses",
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
            N::InternationalizedLabel => Self::InternationalizedLabel,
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

/// A text refused as a host: what every read of a [`HostFormat`] answers when it refuses, and a
/// write of a text or of a name's parts, which judges the text as a read does.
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
        /// Where, in bytes from the start of the text given. `NAME_TOO_LONG` has none.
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

/// Judges the text as a host. A name's two forms are written into `forms`, and an internationalized
/// label of a name is refused where `refuse_idn`, as a host name's format refuses it.
pub(crate) fn scan(t: &[u8], forms: &mut Forms, refuse_idn: bool) -> Result<Read, Fault> {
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
    host_name::scan(t, forms, refuse_idn)
        .map(|()| Read::Name)
        .map_err(|(reason, index)| (reason.into(), index))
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

    /// [`HostFormat::STANDARD`]'s read.
    fn from_str(text: &str) -> Result<Self, HostError> {
        HostFormat::STANDARD.read(text)
    }
}

/// The parts of a host, as a read hands them to a value function and a write by parts takes them:
/// a name's text as given and whether it holds an A-label or a U-label, or an address's bits, the
/// first octet the highest. A function that makes nothing of them makes a read that allocates
/// nothing, of a name whose labels NFC's quick check settles, as
/// [`HostNameFormat`](crate::HostNameFormat) says under Allocation.
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::HostParts;
/// fn f(parts: HostParts<'_>) -> u8 {
///     match parts {
///         HostParts::Name { .. } => 0,
///         HostParts::Ipv4(_) => 1,
///         HostParts::Ipv6(_) => 2,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::HostParts;
/// fn f(parts: HostParts<'_>) -> u8 {
///     match parts {
///         HostParts::Name { .. } => 0,
///         HostParts::Ipv4(_) => 1,
///         HostParts::Ipv6(_) => 2,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostParts<'t> {
    /// A host name: its text as given, and whether it holds an A-label or a U-label. Where it
    /// holds none, its two forms are the text with ASCII's letters in lower case.
    Name {
        /// The name's text, as given.
        text: &'t str,
        /// Whether the name holds an A-label or a U-label. A write does not read it: the text
        /// says it.
        idn: bool,
    },
    /// An IPv4 address's bits.
    Ipv4(u32),
    /// An IPv6 address's bits, of a text bracketed or bare.
    Ipv6(u128),
}

impl<'t> HostParts<'t> {
    /// The parts of a text read as a host, `t` being that text.
    pub(crate) fn of(read: &Read, t: &'t [u8], forms: &Forms) -> Self {
        match read {
            Read::Name => HostParts::Name {
                text: judged_str(t),
                idn: forms.internationalized,
            },
            Read::Ipv4(address) => HostParts::Ipv4(u32::from(*address)),
            Read::Ipv6(address) => HostParts::Ipv6(u128::from(*address)),
        }
    }
}

/// The host a text was read as, its name kept from `forms`.
pub(crate) fn host_of(read: Read, forms: &Forms) -> Host {
    match read {
        Read::Name => Host::Name(HostName::from_forms(forms)),
        Read::Ipv4(address) => Host::Ipv4(address),
        Read::Ipv6(address) => Host::Ipv6(address),
    }
}

/// Appends a host's text: a name's U-label form, or an address's one spelling, with brackets
/// about an IPv6 address where `bracketed`.
pub(crate) fn append_host<S: Sink>(sink: &mut S, host: &Host, bracketed: bool) {
    match host {
        Host::Name(name) => sink.append(name.unicode()),
        Host::Ipv4(address) => append_address(sink, address),
        Host::Ipv6(address) => {
            if bracketed {
                sink.append_ascii(b'[');
            }
            append_address(sink, address);
            if bracketed {
                sink.append_ascii(b']');
            }
        }
    }
}

/// Judges a name's text given as parts, as a host name, so that what is written reads back as a
/// name: no host name is an address's text.
pub(crate) fn judge_name(text: &str, refuse_idn: bool) -> Result<bool, Fault> {
    let mut forms = Forms::new();
    host_name::scan(text.as_bytes(), &mut forms, refuse_idn)
        .map_err(|(reason, index)| (reason.into(), index))?;
    Ok(forms.internationalized)
}

/// Reads a host, and writes it: a name, a dotted quad or an IPv6 address, bracketed or bare. It has
/// no option, so every format is [`HostFormat::STANDARD`], and it has no builder.
///
/// A text that begins `[` or holds `:` is an IPv6 address, bracketed or bare; otherwise an IPv4
/// address; otherwise, where it is digits and dots, it is refused as no IPv4 address; otherwise a
/// host name. A zone identifier is refused.
///
/// A host's value is its member's: `[::1]`, `::1` and `0:0:0:0:0:0:0:1` are one value, and
/// `127.0.0.1` and `::ffff:127.0.0.1` are two. A write spells a host as `Display` does: a name's
/// U-label form, a dotted quad, or an IPv6 address in RFC 5952's text, never bracketed. Every host
/// is written: an `Ipv6Addr` holds no scope, which a text has no place for.
///
/// ```
/// use ltr8_internet::{Host, HostFormat};
///
/// let host = HostFormat::STANDARD.read("[2001:DB8::1]")?;
/// assert!(matches!(host, Host::Ipv6(_)));
/// let mut text = String::new();
/// HostFormat::STANDARD.write(&mut text, &host)?;
/// assert_eq!(text, "2001:db8::1");
/// # Ok::<(), ltr8_internet::HostError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostFormat {
    // A format of no option, which a program cannot make but as the one there is.
    _none: (),
}

impl HostFormat {
    /// The format of every host.
    pub const STANDARD: Self = Self { _none: () };

    fn judge(t: &[u8], forms: &mut Forms) -> Result<Read, HostError> {
        scan(t, forms, false).map_err(|(reason, index)| HostError::Syntax { reason, index })
    }

    /// Reads the text to a host.
    ///
    /// A text is anything that gives its bytes, and an index counts bytes from the start of the
    /// text given, a slice of a larger one among them.
    ///
    /// # Errors
    ///
    /// The text is no host, with the [`HostReason`] and its index.
    pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<Host, HostError> {
        let mut forms = Forms::new();
        let read = Self::judge(text.as_ref(), &mut forms)?;
        Ok(host_of(read, &forms))
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<Host> {
        let mut forms = Forms::new();
        let read = scan(text.as_ref(), &mut forms, false).ok()?;
        Some(host_of(read, &forms))
    }

    /// Reads the text and answers it as it was given, borrowed: a text that
    /// [`read`](Self::read) reads, refused where `read` refuses it, with the same error.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Result<&'t str, HostError> {
        let text = text.as_ref();
        Self::judge(text, &mut Forms::new())?;
        Ok(judged_str(text))
    }

    /// What [`read_str`](Self::read_str) answers, or `None` where it refuses.
    #[must_use]
    pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
        let text = text.as_ref();
        scan(text, &mut Forms::new(), false).ok()?;
        Some(judged_str(text))
    }

    /// Reads the text and answers what the caller's function makes of the host's
    /// [`HostParts`]. The function is called once, after the text is judged, and never for a text
    /// refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(HostParts<'t>) -> V,
    ) -> Result<V, HostError> {
        let text = text.as_ref();
        let mut forms = Forms::new();
        let read = Self::judge(text, &mut forms)?;
        Ok(value(HostParts::of(&read, text, &forms)))
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls the
    /// function only for a text it reads.
    pub fn try_read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(HostParts<'t>) -> V,
    ) -> Option<V> {
        let text = text.as_ref();
        let mut forms = Forms::new();
        let read = scan(text, &mut forms, false).ok()?;
        Some(value(HostParts::of(&read, text, &forms)))
    }

    /// Whether [`read`](Self::read) reads the text. It makes no error, and allocates nothing for a
    /// name whose labels NFC's quick check settles, as
    /// [`HostNameFormat`](crate::HostNameFormat) says under Allocation.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        scan(text.as_ref(), &mut Forms::new(), false).is_ok()
    }

    /// Appends the host as `Display` spells it: a name's U-label form, a dotted quad, or an IPv6
    /// address in RFC 5952's text with no brackets, which [`read`](Self::read) gives back as an
    /// equal host.
    ///
    /// # Errors
    ///
    /// None: the format has no option, and every host has a text. It is a `Result` so that a write
    /// is made as every other is.
    pub fn write<S: Sink>(&self, sink: &mut S, host: &Host) -> Result<(), HostError> {
        append_host(sink, host, false);
        Ok(())
    }

    /// Appends the host of these parts, so that what [`read_value`](Self::read_value) hands goes
    /// both ways: the text appended reads back to an equal host. An address is spelled as
    /// [`write`](Self::write) spells it. A name's text is judged as a host name and appended as
    /// given, as [`write_str`](Self::write_str) appends a text, and not in the U-label form that
    /// `write` appends: `Example.COM` is appended as `Example.COM`, where `write` of the host read
    /// from it appends `example.com`. Its `idn` is not read.
    ///
    /// # Errors
    ///
    /// A name's text is no host name, with the [`HostReason`] and its index into the text. Nothing
    /// is appended.
    pub fn write_parts<S: Sink>(
        &self,
        sink: &mut S,
        parts: HostParts<'_>,
    ) -> Result<(), HostError> {
        match parts {
            HostParts::Name { text, .. } => {
                judge_name(text, false)
                    .map_err(|(reason, index)| HostError::Syntax { reason, index })?;
                sink.append(text);
            }
            HostParts::Ipv4(bits) => append_address(sink, Ipv4Addr::from(bits)),
            HostParts::Ipv6(bits) => append_address(sink, Ipv6Addr::from(bits)),
        }
        Ok(())
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged: a bracketed address, or a name's A-label form.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text. Nothing is appended.
    pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), HostError> {
        Self::judge(text.as_bytes(), &mut Forms::new())?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the host: always, since every host has a text.
    #[must_use]
    pub fn is_writable(&self, host: &Host) -> bool {
        let _ = host;
        true
    }

    /// Whether [`write_parts`](Self::write_parts) writes the host of these parts: an address
    /// always, and a name where its text is a host name.
    #[must_use]
    pub fn is_writable_parts(&self, parts: HostParts<'_>) -> bool {
        match parts {
            HostParts::Name { text, .. } => judge_name(text, false).is_ok(),
            _ => true,
        }
    }

    /// Whether [`write_str`](Self::write_str) writes the text, which is where
    /// [`is_valid`](Self::is_valid) is true.
    #[must_use]
    pub fn is_writable_str(&self, text: &str) -> bool {
        self.is_valid(text)
    }
}

impl Default for HostFormat {
    /// [`HostFormat::STANDARD`].
    fn default() -> Self {
        Self::STANDARD
    }
}
