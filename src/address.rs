//! IPv4 and IPv6 addresses, read from the left and refused at the first character that cannot
//! continue one. The value is the host's type, `core::net`'s.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::Write as _;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{BuildError, code_enum, refusal_error};
use crate::network::{Ipv4Network, Ipv6Network, Net, canonical, inside, wanted};
use crate::sink::Sink;
use crate::text::{Stack, hex_value};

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
    /// A text refused as an address, or an address that a format's options refuse: what every read
    /// and write of an [`Ipv4AddressFormat`] and an [`Ipv6AddressFormat`] answers when it refuses.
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
    "The address is one that the format's options refuse, read or to be written."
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

/// The judged text as a `str`. A judged address is ASCII.
pub(crate) fn judged_str(text: &[u8]) -> &str {
    core::str::from_utf8(text).unwrap_or("")
}

fn read_ipv4(t: &[u8]) -> Result<Ipv4Addr, Fault> {
    let mut octets = [0u8; 4];
    scan_ipv4(t, 0, t.len(), 0, &mut octets)?;
    Ok(Ipv4Addr::from(octets))
}

fn read_ipv6(t: &[u8]) -> Result<Ipv6Addr, Fault> {
    scan_ipv6(t, 0, t.len()).map(Ipv6Addr::from)
}

/// Appends an address as its `Display` spells it, which is the one spelling a write chooses, with
/// no allocation of its own.
pub(crate) fn append_address<S: Sink + ?Sized>(sink: &mut S, address: impl core::fmt::Display) {
    // An IPv6 address is at most 45 characters, as `::ffff:255.255.255.255` with groups before.
    let mut text = Stack::<45>::new();
    let _ = write!(text, "{address}");
    sink.append(text.as_str());
}

macro_rules! address_format {
    (
        $format:ident, $builder:ident, $network:ident, $address:ident, $bits:ident, $read:ident,
        $family:literal, $spelling:literal, $example:literal
    ) => {
        #[doc = concat!("Reads and writes an ", $family, " address, under options that limit what is")]
        /// admitted: one value for both directions.
        ///
        /// | Option | Admits |
        /// |---|---|
        /// | `within` | an address inside one of the networks, which are not empty |
        /// | `excluding` | an address inside none of the networks |
        ///
        /// Each option is unset until it is given. A network of an option is a set of addresses and
        /// its host bits mean nothing, a list is a set, and an empty `excluding` excludes nothing.
        /// The options are judged once the text is an address, `within` first, and a write of an
        /// address is held to them as a read is. Options make no format where `within` is empty.
        ///
        #[doc = concat!("A write spells an address ", $spelling, ", as `Display` does: the one")]
        /// spelling the format chooses, which its read gives back as the same address.
        ///
        /// Two formats made of the same options are equal, once each is resolved: the networks
        /// are held without host bits, in order and without one that another holds, so lists
        /// written differently that admit the same addresses make one format, and equal formats
        /// answer every text alike. An empty `excluding` is one left out. A format of no list is
        /// a `const`; one with a list is `Clone`, and holds the list in one allocation.
        ///
        #[doc = $example]
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $format {
            within: Option<Box<[$network]>>,
            excluding: Option<Box<[$network]>>,
        }

        #[doc = concat!("The options of an [`", stringify!($format), "`], set one at a time. A setter")]
        /// that is called twice keeps the second.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[must_use]
        pub struct $builder {
            within: Option<Vec<$network>>,
            excluding: Option<Vec<$network>>,
        }

        impl $format {
            /// The format with no option set: every address is admitted.
            pub const STANDARD: Self = Self {
                within: None,
                excluding: None,
            };

            /// Begins a format whose options are set one at a time.
            pub const fn builder() -> $builder {
                $builder {
                    within: None,
                    excluding: None,
                }
            }

            /// The networks of `within`, as the format holds them: without host bits, in order and
            /// without one that another holds. `None` where it is not set.
            #[must_use]
            pub fn within(&self) -> Option<&[$network]> {
                self.within.as_deref()
            }

            /// The networks of `excluding`, held as `within`'s are. `None` where it is not set or
            /// is empty.
            #[must_use]
            pub fn excluding(&self) -> Option<&[$network]> {
                self.excluding.as_deref()
            }

            fn judge(&self, t: &[u8]) -> Result<$address, AddressParserError> {
                let address = $read(t).map_err(syntax)?;
                self.held(address)?;
                Ok(address)
            }

            /// Holds an address to the options, `within` first.
            fn held(&self, address: $address) -> Result<(), AddressParserError> {
                let value = <$network as Net>::number(address);
                let constraint = if self.within.as_ref().is_some_and(|within| !inside(within, value)) {
                    AddressConstraint::Within
                } else if self.excluding.as_ref().is_some_and(|excluding| inside(excluding, value)) {
                    AddressConstraint::Excluding
                } else {
                    return Ok(());
                };
                Err(AddressParserError::Constraint { constraint })
            }

            /// Reads the text to an address.
            ///
            /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and
            /// an index counts bytes. A range of a larger text is read from a slice of it, and an
            /// index counts from the slice's start.
            ///
            /// # Errors
            ///
            /// The text is no address, with the [`AddressReason`] and the index of the first
            /// character that cannot continue one, or it is an address that the options refuse.
            pub fn read<T: AsRef<[u8]> + ?Sized>(
                &self,
                text: &T,
            ) -> Result<$address, AddressParserError> {
                self.judge(text.as_ref())
            }

            /// What [`read`](Self::read) answers, or `None` where it refuses.
            #[must_use]
            pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<$address> {
                self.judge(text.as_ref()).ok()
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
            ) -> Result<&'t str, AddressParserError> {
                let text = text.as_ref();
                self.judge(text)?;
                Ok(judged_str(text))
            }

            /// What [`read_str`](Self::read_str) answers, or `None` where it refuses.
            #[must_use]
            pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
                let text = text.as_ref();
                self.judge(text).ok()?;
                Some(judged_str(text))
            }

            #[doc = concat!("Reads the text and answers what the caller's function makes of the address's")]
            #[doc = concat!("bits, a `", stringify!($bits), "`, the first octet the highest. The")]
            /// function is called once, after the text is judged by every option, and never for a
            /// text refused.
            ///
            /// # Errors
            ///
            /// Those of [`read`](Self::read).
            pub fn read_value<V, T: AsRef<[u8]> + ?Sized>(
                &self,
                text: &T,
                value: impl FnOnce($bits) -> V,
            ) -> Result<V, AddressParserError> {
                self.judge(text.as_ref()).map(|address| value($bits::from(address)))
            }

            /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls
            /// the function only for a text it reads.
            pub fn try_read_value<V, T: AsRef<[u8]> + ?Sized>(
                &self,
                text: &T,
                value: impl FnOnce($bits) -> V,
            ) -> Option<V> {
                self.try_read(text).map(|address| value($bits::from(address)))
            }

            /// Whether [`read`](Self::read) reads the text. It makes no error and allocates
            /// nothing.
            #[must_use]
            pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
                self.judge(text.as_ref()).is_ok()
            }

            /// Appends the address in the format's one spelling, which the format's
            /// [`read`](Self::read) gives back as the same address.
            ///
            /// # Errors
            ///
            /// The options refuse the address, as a read of it refuses it:
            /// [`AddressParserError::Constraint`]. Nothing is appended.
            pub fn write<S: Sink>(
                &self,
                sink: &mut S,
                address: $address,
            ) -> Result<(), AddressParserError> {
                self.held(address)?;
                append_address(sink, address);
                Ok(())
            }

            /// Appends the address of these bits, as [`write`](Self::write) appends it, so that
            /// what [`read_value`](Self::read_value) hands goes both ways.
            ///
            /// # Errors
            ///
            /// Those of [`write`](Self::write).
            pub fn write_parts<S: Sink>(
                &self,
                sink: &mut S,
                bits: $bits,
            ) -> Result<(), AddressParserError> {
                self.write(sink, $address::from(bits))
            }

            /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a
            /// text read and written goes both ways unchanged under every option.
            ///
            /// # Errors
            ///
            /// Those of [`read`](Self::read) of the text. Nothing is appended.
            pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), AddressParserError> {
                self.judge(text.as_bytes())?;
                sink.append(text);
                Ok(())
            }

            /// Whether [`write`](Self::write) writes the address. It spells nothing and allocates
            /// nothing.
            #[must_use]
            pub fn is_writable(&self, address: $address) -> bool {
                self.held(address).is_ok()
            }

            /// Whether [`write_parts`](Self::write_parts) writes the address of these bits.
            #[must_use]
            pub fn is_writable_parts(&self, bits: $bits) -> bool {
                self.is_writable($address::from(bits))
            }

            /// Whether [`write_str`](Self::write_str) writes the text, which is where
            /// [`is_valid`](Self::is_valid) is true.
            #[must_use]
            pub fn is_writable_str(&self, text: &str) -> bool {
                self.is_valid(text)
            }
        }

        impl Default for $format {
            #[doc = concat!("[`", stringify!($format), "::STANDARD`].")]
            fn default() -> Self {
                Self::STANDARD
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

            /// Makes the format.
            ///
            /// # Errors
            ///
            /// `within` is empty, which admits no address.
            pub fn build(self) -> Result<$format, BuildError> {
                if self.within.as_ref().is_some_and(Vec::is_empty) {
                    return Err(BuildError("within is empty, which admits no address"));
                }
                Ok($format {
                    within: self.within.map(|networks| canonical(&networks, true)),
                    excluding: wanted(self.excluding.map(|networks| canonical(&networks, true))),
                })
            }
        }
    };
}

address_format!(
    Ipv4AddressFormat,
    Ipv4AddressFormatBuilder,
    Ipv4Network,
    Ipv4Addr,
    u32,
    read_ipv4,
    "IPv4",
    "as four decimal octets with no leading zero",
    "```\nuse ltr8_internet::{Ipv4AddressFormat, Ipv4Network};\n\nlet address = Ipv4AddressFormat::STANDARD.read(\"192.0.2.1\")?;\nassert_eq!(address.octets(), [192, 0, 2, 1]);\nassert!(!Ipv4AddressFormat::STANDARD.is_valid(\"192.0.2.01\"));\n\nlet internal = Ipv4AddressFormat::builder()\n    .within(&[\"10.0.0.0/8\".parse::<Ipv4Network>()?])\n    .build()?;\nassert!(internal.try_read(\"192.0.2.1\").is_none());\nlet mut text = String::new();\ninternal.write_parts(&mut text, 0x0A01_0203)?;\nassert_eq!(text, \"10.1.2.3\");\n# Ok::<(), Box<dyn core::error::Error>>(())\n```"
);
address_format!(
    Ipv6AddressFormat,
    Ipv6AddressFormatBuilder,
    Ipv6Network,
    Ipv6Addr,
    u128,
    read_ipv6,
    "IPv6",
    "as RFC 5952 section 4 writes it, in lower case with the longest run of two or more zero groups as `::`",
    "```\nuse ltr8_internet::Ipv6AddressFormat;\n\nlet address = Ipv6AddressFormat::STANDARD.read(\"2001:DB8:0:0::1\")?;\nlet mut text = String::new();\nIpv6AddressFormat::STANDARD.write(&mut text, address)?;\nassert_eq!(text, \"2001:db8::1\");\nassert!(!Ipv6AddressFormat::STANDARD.is_valid(\"fe80::1%eth0\"));\n# Ok::<(), Box<dyn core::error::Error>>(())\n```"
);
