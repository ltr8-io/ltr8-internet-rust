//! IPv4 and IPv6 addresses, read from the left and refused at the first character that cannot
//! continue one. The value is the host's type, `core::net`'s.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::error::Error;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{BuildError, code_enum, refusal_error};
use crate::network::{Ipv4Network, Ipv6Network, Net, canonical, inside, wanted};
use crate::text::hex_value;

code_enum! {
    /// Why a text is refused as an IPv4 or IPv6 address. The index is the character that cannot
    /// continue the address, or its end.
    AddressReason, code, "reason" {
        /// A character that cannot stand there. The index is that character.
        UnexpectedCharacter = "UNEXPECTED_CHARACTER" => "a character that cannot stand here",
        /// The text ends where more is needed. The index is the text's length.
        UnexpectedEnd = "UNEXPECTED_END" => "the text ends where more is needed",
        /// A dec-octet that begins `0` and goes on. The index is the digit after the `0`.
        LeadingZero = "LEADING_ZERO" => "a decimal octet with a leading zero",
        /// A dec-octet above 255. The index is the digit that takes it past.
        OctetAbove255 = "OCTET_ABOVE_255" => "a decimal octet above 255",
        /// A `.` after the fourth dec-octet. The index is that `.`.
        OctetCount = "OCTET_COUNT" => "a dot after the fourth decimal octet",
        /// A fifth hexadecimal digit in a group. The index is that digit.
        GroupTooLong = "GROUP_TOO_LONG" => "a group of more than four hexadecimal digits",
        /// A group, a `::` or a dotted quad with no room left for it. The index is its first
        /// character, or the `.` of a dotted quad.
        GroupCount = "GROUP_COUNT" => "more groups than an address holds",
        /// A second `::`. The index is its second `:`.
        SecondCompression = "SECOND_COMPRESSION" => "a second double colon",
    }
}

code_enum! {
    /// The option that an address breaks.
    AddressConstraint, name, "option" {
        /// The address is inside none of `within`.
        Within = "within" => "the address is inside none of the networks of within",
        /// The address is inside one of `excluding`.
        Excluding = "excluding" => "the address is inside one of the networks of excluding",
    }
}

refusal_error! {
    option_only;
    /// A text refused as an address, or an address that a parser's options refuse.
    ///
    /// A refusal holds nothing of the text, so it is safe to log. Both variants are
    /// `#[non_exhaustive]`, so that a member can be added to either:
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{AddressParserError, AddressReason};
    /// let _ = AddressParserError::Syntax { reason: AddressReason::UnexpectedEnd, index: 0 };
    /// ```
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{AddressConstraint, AddressParserError};
    /// let _ = AddressParserError::Constraint { constraint: AddressConstraint::Within };
    /// ```
    ///
    /// ```
    /// use ltr8_internet::{AddressConstraint, AddressParserError, AddressReason};
    /// fn f(error: AddressParserError) -> Option<(AddressReason, usize)> {
    ///     match error {
    ///         AddressParserError::Syntax { reason, index, .. } => Some((reason, index)),
    ///         AddressParserError::Constraint { constraint: AddressConstraint::Within, .. } => {
    ///             None
    ///         }
    ///         _ => None,
    ///     }
    /// }
    /// ```
    AddressParserError, AddressReason, AddressConstraint, usize,
    "The text is no address.",
    "The address is one that the parser's options refuse."
}

pub(crate) type Fault = (AddressReason, usize);

const fn digit(b: u8) -> u8 {
    if b.is_ascii_digit() { b - b'0' } else { 10 }
}

/// The dec-octets from number `octet` to the fourth over `t[pos..to]`. Past the first, `pos` is at
/// the `.` before the octet. The octets before it are in `out`.
pub(crate) fn scan_ipv4(
    t: &[u8],
    mut pos: usize,
    to: usize,
    mut octet: usize,
    out: &mut [u8; 4],
) -> Result<(), Fault> {
    while octet < 4 {
        if octet > 0 {
            if pos == to {
                return Err((AddressReason::UnexpectedEnd, to));
            }
            if t[pos] != b'.' {
                return Err((AddressReason::UnexpectedCharacter, pos));
            }
            pos += 1;
        }
        if pos == to {
            return Err((AddressReason::UnexpectedEnd, to));
        }
        let mut value = u32::from(digit(t[pos]));
        if value > 9 {
            return Err((AddressReason::UnexpectedCharacter, pos));
        }
        pos += 1;
        while pos < to && digit(t[pos]) < 10 {
            if value == 0 {
                return Err((AddressReason::LeadingZero, pos));
            }
            value = value * 10 + u32::from(digit(t[pos]));
            if value > 255 {
                return Err((AddressReason::OctetAbove255, pos));
            }
            pos += 1;
        }
        out[octet] = value as u8;
        octet += 1;
    }
    if pos < to {
        let reason = if t[pos] == b'.' {
            AddressReason::OctetCount
        } else {
            AddressReason::UnexpectedCharacter
        };
        return Err((reason, pos));
    }
    Ok(())
}

pub(crate) fn scan_ipv6(t: &[u8], start: usize, to: usize) -> Result<[u8; 16], Fault> {
    use AddressReason::{
        GroupCount, GroupTooLong, LeadingZero, OctetAbove255, SecondCompression, UnexpectedEnd,
    };
    let mut groups = [0u16; 8];
    let mut count = 0usize;
    // Where the `::` stands, in groups, once it has been read.
    let mut compressed: Option<usize> = None;
    let mut pos = start;
    if pos < to && t[pos] == b':' {
        if pos + 1 == to {
            return Err((UnexpectedEnd, to));
        }
        if t[pos + 1] != b':' {
            return Err((AddressReason::UnexpectedCharacter, pos + 1));
        }
        compressed = Some(0);
        pos += 2;
    }
    while pos < to || compressed.is_none() {
        let room = if compressed.is_none() { 8 } else { 7 };
        if pos == to {
            return Err((UnexpectedEnd, to));
        }
        if count == room {
            return Err((GroupCount, pos));
        }
        let first = pos;
        if hex_value(t[pos]) > 15 {
            return Err((AddressReason::UnexpectedCharacter, pos));
        }
        let mut value = u16::from(hex_value(t[pos]));
        pos += 1;
        while pos < to && hex_value(t[pos]) < 16 {
            if pos - first == 4 {
                return Err((GroupTooLong, pos));
            }
            value = (value << 4) | u16::from(hex_value(t[pos]));
            pos += 1;
        }
        if pos < to && t[pos] == b'.' {
            let dot = pos;
            let misplaced = if compressed.is_none() {
                count != 6
            } else {
                count > 5
            };
            if misplaced {
                return Err((GroupCount, dot));
            }
            if t[first..dot].iter().any(|&b| digit(b) > 9) {
                return Err((AddressReason::UnexpectedCharacter, dot));
            }
            if dot - first > 1 && t[first] == b'0' {
                return Err((LeadingZero, dot));
            }
            let mut quad = [0u8; 4];
            let mut number = 0u32;
            for &b in &t[first..dot] {
                number = number * 10 + u32::from(digit(b));
            }
            if number > 255 {
                return Err((OctetAbove255, dot));
            }
            quad[0] = number as u8;
            scan_ipv4(t, dot, to, 1, &mut quad)?;
            groups[count] = (u16::from(quad[0]) << 8) | u16::from(quad[1]);
            groups[count + 1] = (u16::from(quad[2]) << 8) | u16::from(quad[3]);
            count += 2;
            break;
        }
        groups[count] = value;
        count += 1;
        if pos == to {
            break;
        }
        if t[pos] != b':' {
            return Err((AddressReason::UnexpectedCharacter, pos));
        }
        if pos + 1 < to && t[pos + 1] == b':' {
            if compressed.is_some() {
                return Err((SecondCompression, pos + 1));
            }
            if count == 8 {
                return Err((GroupCount, pos));
            }
            compressed = Some(count);
            pos += 2;
        } else {
            if count == room {
                return Err((GroupCount, pos));
            }
            pos += 1;
            if pos == to {
                return Err((UnexpectedEnd, to));
            }
        }
    }
    if compressed.is_none() && count < 8 {
        return Err((UnexpectedEnd, to));
    }
    let mut full = [0u16; 8];
    match compressed {
        Some(at) => {
            full[..at].copy_from_slice(&groups[..at]);
            full[8 - (count - at)..].copy_from_slice(&groups[at..count]);
        }
        None => full = groups,
    }
    let mut octets = [0u8; 16];
    for (at, group) in full.iter().enumerate() {
        octets[at * 2..at * 2 + 2].copy_from_slice(&group.to_be_bytes());
    }
    Ok(octets)
}

fn syntax((reason, index): Fault) -> AddressParserError {
    AddressParserError::Syntax { reason, index }
}

/// Reads an IPv4 address: four dec-octets of `0` to `255` with no leading zero, and nothing else.
///
/// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an index
/// counts bytes. A range of a larger text is read from a slice of it.
///
/// # Errors
///
/// The text is no address, with the [`AddressReason`] and the index of the first character that
/// cannot continue one.
///
/// ```
/// use ltr8_internet::parse_ipv4;
///
/// assert_eq!(parse_ipv4("192.0.2.1")?.octets(), [192, 0, 2, 1]);
/// assert!(parse_ipv4("192.0.2.01").is_err());
/// # Ok::<(), ltr8_internet::AddressParserError>(())
/// ```
pub fn parse_ipv4<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Ipv4Addr, AddressParserError> {
    let t = text.as_ref();
    let mut octets = [0u8; 4];
    scan_ipv4(t, 0, t.len(), 0, &mut octets).map_err(syntax)?;
    Ok(Ipv4Addr::from(octets))
}

/// Reads an IPv6 address as RFC 4291 section 2.2 writes it: eight groups of one to four
/// hexadecimal digits of either case, `::` once for one or more zero groups, and a dotted quad in
/// the last 32 bits. A zone identifier is refused.
///
/// A text is anything that gives its bytes, and an index counts bytes.
///
/// # Errors
///
/// The text is no address, with the [`AddressReason`] and the index of the first character that
/// cannot continue one.
///
/// ```
/// use ltr8_internet::parse_ipv6;
///
/// assert_eq!(parse_ipv6("2001:DB8::1")?.to_string(), "2001:db8::1");
/// assert!(parse_ipv6("fe80::1%eth0").is_err());
/// # Ok::<(), ltr8_internet::AddressParserError>(())
/// ```
pub fn parse_ipv6<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Ipv6Addr, AddressParserError> {
    let t = text.as_ref();
    scan_ipv6(t, 0, t.len()).map(Ipv6Addr::from).map_err(syntax)
}

/// Whether the text is an IPv4 address.
#[must_use]
pub fn is_ipv4<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
    parse_ipv4(text).is_ok()
}

/// Whether the text is an IPv6 address.
#[must_use]
pub fn is_ipv6<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
    parse_ipv6(text).is_ok()
}

macro_rules! address_parser {
    (
        $parser:ident, $builder:ident, $network:ident, $address:ident, $parse:ident, $family:literal
    ) => {
        #[doc = concat!("A reader of ", $family, " addresses whose options limit what is admitted.")]
        ///
        /// | Option | Admits |
        /// |---|---|
        /// | `within` | an address inside one of the networks, which are not empty |
        /// | `excluding` | an address inside none of the networks |
        ///
        /// Each option is unset until it is given. A network of an option is a set of addresses and
        /// its host bits mean nothing, a list is a set, and an empty `excluding` excludes nothing.
        /// The options are judged once the text is an address, `within` first. Options make no
        /// parser where `within` is empty.
        ///
        /// Two parsers made of the same options are equal, once each is resolved: the networks
        /// are held without host bits, in order and without one that another holds, so lists
        /// written differently that admit the same addresses make one parser, and equal parsers
        /// answer every text alike. An empty `excluding` is one left out.
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $parser {
            within: Option<Box<[$network]>>,
            excluding: Option<Box<[$network]>>,
        }

        #[doc = concat!("The options of an [`", stringify!($parser), "`], set one at a time. A setter")]
        /// that is called twice keeps the second.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[must_use]
        pub struct $builder {
            within: Option<Vec<$network>>,
            excluding: Option<Vec<$network>>,
        }

        impl $parser {
            /// The parser with no option set: every address is admitted.
            pub const ANY: Self = Self {
                within: None,
                excluding: None,
            };

            /// Begins a parser whose options are set one at a time.
            pub const fn builder() -> $builder {
                $builder {
                    within: None,
                    excluding: None,
                }
            }

            /// Reads the text to an address.
            ///
            /// # Errors
            ///
            /// The text is no address, or it is one that the options refuse.
            pub fn parse<T: AsRef<[u8]> + ?Sized>(
                &self,
                text: &T,
            ) -> Result<$address, AddressParserError> {
                let address = $parse(text)?;
                match self.violation(&address) {
                    Some(constraint) => Err(AddressParserError::Constraint {
                constraint,
            }),
                    None => Ok(address),
                }
            }

            /// Whether the text is one that [`parse`](Self::parse) reads.
            #[must_use]
            pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
                self.parse(text).is_ok()
            }

            /// The option that an address breaks, or none.
            #[must_use]
            pub fn violation(&self, address: &$address) -> Option<AddressConstraint> {
                let value = <$network as Net>::number(*address);
                if let Some(within) = &self.within {
                    if !inside(within, value) {
                        return Some(AddressConstraint::Within);
                    }
                }
                if let Some(excluding) = &self.excluding {
                    if inside(excluding, value) {
                        return Some(AddressConstraint::Excluding);
                    }
                }
                None
            }
        }

        impl $builder {
            /// Admits an address inside one of these networks.
            pub fn within(mut self, networks: &[$network]) -> Self {
                self.within = Some(networks.to_vec());
                self
            }

            /// Admits an address inside none of these networks.
            pub fn excluding(mut self, networks: &[$network]) -> Self {
                self.excluding = Some(networks.to_vec());
                self
            }

            /// Makes the parser.
            ///
            /// # Errors
            ///
            /// `within` is empty, which admits no address.
            pub fn build(self) -> Result<$parser, BuildError> {
                if self.within.as_ref().is_some_and(Vec::is_empty) {
                    return Err(BuildError("within is empty, which admits no address"));
                }
                Ok($parser {
                    within: self.within.map(|networks| canonical(&networks, true)),
                    excluding: wanted(self.excluding.map(|networks| canonical(&networks, true))),
                })
            }
        }
    };
}

address_parser!(
    Ipv4AddressParser,
    Ipv4AddressParserBuilder,
    Ipv4Network,
    Ipv4Addr,
    parse_ipv4,
    "IPv4"
);
address_parser!(
    Ipv6AddressParser,
    Ipv6AddressParserBuilder,
    Ipv6Network,
    Ipv6Addr,
    parse_ipv6,
    "IPv6"
);
