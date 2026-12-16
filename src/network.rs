//! CIDR networks of IPv4 (RFC 4632) and of IPv6 (RFC 4291 section 2.3): an address and a prefix
//! length, whose host bits are kept as they were written. Rust's standard library has no type for
//! one.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Write as _};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use crate::address::{AddressReason, scan_ipv4, scan_ipv6};
use crate::error::{BuildError, code_enum, refusal_error};
use crate::text::Stack;

code_enum! {
    /// Why a text is refused as a network, judged in this order.
    NetworkReason, code, "reason" {
        /// No `/`, or more than one. The index is the text's length, or the second `/`.
        Slash = "SLASH" => "no slash, or more than one",
        /// The prefix length is empty, begins `0` and goes on, has four digits or holds a
        /// character that is no digit. The index is that character, or the text's length.
        PrefixLength = "PREFIX_LENGTH" => "a prefix length that is no number of up to three digits",
        /// The prefix length is above 32 or 128. The index is its first digit.
        PrefixAboveWidth = "PREFIX_ABOVE_WIDTH" => "a prefix length above the width of the address",
        /// The address is no address of the family. The index is that of the address's own
        /// refusal.
        Address = "ADDRESS" => "an address that is no address of the family",
    }
}

code_enum! {
    /// The option or the rule that a network breaks, in the order in which they are judged.
    NetworkConstraint, name, "option" {
        /// A bit past the prefix is set. It is a rule of the parser and no option.
        ZeroHostBits = "zero_host_bits" => "the network has a host bit set",
        /// The prefix length is below `min_prefix`.
        MinPrefix = "min_prefix" => "the prefix length is below min_prefix",
        /// The prefix length is above `max_prefix`.
        MaxPrefix = "max_prefix" => "the prefix length is above max_prefix",
        /// The network is a subnet of none of `within`.
        Within = "within" => "the network is a subnet of none of the networks of within",
        /// The network overlaps one of `excluding`.
        Excluding = "excluding" => "the network overlaps one of the networks of excluding",
    }
}

refusal_error! {
    /// A text refused as a network, or a network that a parser's rule and options refuse.
    ///
    /// A refusal holds nothing of the text. Both variants are `#[non_exhaustive]`:
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{NetworkParserError, NetworkReason};
    /// let _ = NetworkParserError::Syntax { reason: NetworkReason::Slash, index: 0 };
    /// ```
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{NetworkConstraint, NetworkParserError};
    /// let _ = NetworkParserError::Constraint { constraint: NetworkConstraint::Within };
    /// ```
    ///
    /// ```
    /// use ltr8_internet::{NetworkParserError, NetworkReason};
    /// fn f(error: NetworkParserError) -> Option<(NetworkReason, usize)> {
    ///     match error {
    ///         NetworkParserError::Syntax { reason, index, .. } => Some((reason, index)),
    ///         _ => None,
    ///     }
    /// }
    /// ```
    NetworkParserError, NetworkReason, NetworkConstraint, usize,
    "The text is no network.",
    "The text is a network that the parser's rule or options refuse."
}

/// A prefix length above the width of the family.
///
/// Its field is private, so that a program cannot make one:
///
/// ```compile_fail,E0423
/// let _ = ltr8_internet::PrefixLengthError(0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrefixLengthError(pub(crate) u8);

impl fmt::Display for PrefixLengthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a prefix length above the width of the address, {}",
            self.0
        )
    }
}

impl Error for PrefixLengthError {}

/// What the two families share, so that the lists of an option are held and asked alike.
pub(crate) trait Net: Copy {
    type Address: Copy;
    fn number(address: Self::Address) -> u128;
    fn start(&self) -> u128;
    fn end(&self) -> u128;
    fn masked(&self) -> Self;
    /// The network that the two make, where they are the two halves of it.
    fn joined(&self, next: &Self) -> Option<Self>;
}

/// The networks of a list as a set: without host bits, in order, without one that another holds,
/// and, where `join` says, with two halves of a network as the network, so that lists that admit
/// the same addresses are the same list. A list of what a network must be a subnet of is not
/// joined: a network is no subnet of either half of itself.
pub(crate) fn canonical<N: Net>(networks: &[N], join: bool) -> Box<[N]> {
    let mut sorted: Vec<N> = networks.iter().map(Net::masked).collect();
    // The wider network first where two start together, so that it is kept and the rest go.
    sorted.sort_by(|a, b| a.start().cmp(&b.start()).then(b.end().cmp(&a.end())));
    let mut kept: Vec<N> = Vec::with_capacity(sorted.len());
    for network in sorted {
        if kept.last().is_none_or(|last| network.start() > last.end()) {
            // Two halves of a network are the network, and the network and its sibling are
            // their own parent in turn, so that a set of addresses is one list.
            let mut joined = network;
            while let Some(parent) = kept
                .last()
                .and_then(|last| last.joined(&joined))
                .filter(|_| join)
            {
                kept.pop();
                joined = parent;
            }
            kept.push(joined);
        }
    }
    kept.into_boxed_slice()
}

/// A list of networks that excludes something, or none.
pub(crate) fn wanted<N>(list: Option<Box<[N]>>) -> Option<Box<[N]>> {
    list.filter(|networks| !networks.is_empty())
}

/// Whether the address is inside one of the networks of a canonical list.
pub(crate) fn inside<N: Net>(list: &[N], address: u128) -> bool {
    let after = list.partition_point(|network| network.start() <= address);
    after > 0 && address <= list[after - 1].end()
}

/// Whether the network is a subnet of one of the networks of a canonical list.
pub(crate) fn inside_network<N: Net>(list: &[N], network: &N) -> bool {
    let after = list.partition_point(|candidate| candidate.start() <= network.start());
    after > 0 && network.end() <= list[after - 1].end()
}

/// Whether the network overlaps one of the networks of a canonical list.
pub(crate) fn overlaps_any<N: Net>(list: &[N], network: &N) -> bool {
    let after = list.partition_point(|candidate| candidate.start() <= network.end());
    after > 0 && network.start() <= list[after - 1].end()
}

type Fault = (NetworkReason, usize);

/// A network's text: exactly one `/`, then its prefix length, then the address before it.
fn scan_network<A>(
    t: &[u8],
    width: u8,
    address: impl FnOnce(&[u8], usize) -> Result<A, (AddressReason, usize)>,
) -> Result<(A, u8), Fault> {
    let mut slashes = t.iter().enumerate().filter(|(_, b)| **b == b'/');
    let Some((slash, _)) = slashes.next() else {
        return Err((NetworkReason::Slash, t.len()));
    };
    if let Some((second, _)) = slashes.next() {
        return Err((NetworkReason::Slash, second));
    }
    let start = slash + 1;
    if start == t.len() {
        return Err((NetworkReason::PrefixLength, t.len()));
    }
    let mut length = 0u32;
    for (at, &b) in t.iter().enumerate().skip(start) {
        if !b.is_ascii_digit() || at - start == 3 || (at > start && length == 0) {
            return Err((NetworkReason::PrefixLength, at));
        }
        length = length * 10 + u32::from(b - b'0');
    }
    if length > u32::from(width) {
        return Err((NetworkReason::PrefixAboveWidth, start));
    }
    let address = address(t, slash).map_err(|(_, index)| (NetworkReason::Address, index))?;
    Ok((address, length as u8))
}

fn syntax((reason, index): Fault) -> NetworkParserError {
    NetworkParserError::Syntax { reason, index }
}

macro_rules! family {
    (
        $network:ident, $parser:ident, $builder:ident, $address:ident, $int:ident, $width:literal,
        $family:literal, $scan:expr, $examples:literal
    ) => {
        #[doc = concat!("A network of ", $family, ": an address and a prefix length. Its host bits")]
        /// are kept as they were written, so `10.0.0.1/8` is a network that is not `10.0.0.0/8`,
        /// and a parser holds a network to zero host bits where its caller wants that.
        ///
        /// Two networks are equal when their addresses and their prefix lengths are.
        ///
        #[doc = $examples]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $network {
            address: $address,
            length: u8,
        }

        impl Net for $network {
            type Address = $address;

            fn number(address: $address) -> u128 {
                u128::from($int::from(address))
            }

            fn start(&self) -> u128 {
                u128::from(self.network_bits())
            }

            fn end(&self) -> u128 {
                u128::from(self.network_bits() | !self.mask())
            }

            fn masked(&self) -> Self {
                Self {
                    address: $address::from(self.network_bits()),
                    length: self.length,
                }
            }

            fn joined(&self, next: &Self) -> Option<Self> {
                // The halves of a network are of one length, and the first starts where the whole
                // does, which is a multiple of the whole's size: its bit of that size is 0.
                let size = 1u128 << ($width - self.length.min($width));
                let adjacent = self.length > 0
                    && self.length == next.length
                    && self.end() + 1 == next.start()
                    && self.start() & size == 0;
                adjacent.then(|| Self {
                    address: self.masked().address,
                    length: self.length - 1,
                })
            }
        }

        impl $network {
            /// The family's width in bits.
            pub const BITS: u8 = $width;

            /// A network from an address and a prefix length.
            ///
            /// # Errors
            ///
            /// The prefix length is above the family's width.
            pub const fn new(address: $address, length: u8) -> Result<Self, PrefixLengthError> {
                if length > $width {
                    return Err(PrefixLengthError(length));
                }
                Ok(Self { address, length })
            }

            /// Reads a network: an address, a `/` and a prefix length of one to three digits with
            /// no leading zero, at most the family's width. The host bits are kept.
            ///
            /// A text is anything that gives its bytes, and an index counts bytes.
            ///
            /// # Errors
            ///
            /// The text is no network, with the [`NetworkReason`] and its index.
            pub fn parse<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, NetworkParserError> {
                let (address, length) = scan_network(text.as_ref(), $width, $scan).map_err(syntax)?;
                Ok(Self { address, length })
            }

            /// Whether the text is a network that [`parse`](Self::parse) reads.
            #[must_use]
            pub fn is_valid<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
                Self::parse(text).is_ok()
            }

            /// The address, as written, with its host bits.
            #[must_use]
            pub const fn address(&self) -> $address {
                self.address
            }

            /// The prefix length.
            #[must_use]
            pub const fn prefix_length(&self) -> u8 {
                self.length
            }

            fn mask(&self) -> $int {
                if self.length == 0 {
                    0
                } else {
                    $int::MAX << ($width - self.length)
                }
            }

            fn network_bits(&self) -> $int {
                $int::from(self.address) & self.mask()
            }

            /// Whether no bit past the prefix is set.
            #[must_use]
            pub fn host_bits_are_zero(&self) -> bool {
                $int::from(self.address) == self.network_bits()
            }

            /// Whether the address is inside the network, whatever its host bits.
            #[must_use]
            pub fn contains(&self, address: &$address) -> bool {
                $int::from(*address) & self.mask() == self.network_bits()
            }

            /// Whether the other network is a subnet of this one: its prefix is as long and it
            /// begins inside. Host bits mean nothing.
            #[must_use]
            pub fn contains_network(&self, other: &Self) -> bool {
                other.length >= self.length && self.contains(&other.address)
            }

            /// Whether the two networks hold an address in common.
            #[must_use]
            pub fn overlaps(&self, other: &Self) -> bool {
                self.contains_network(other) || other.contains_network(self)
            }

            /// The two networks of one more bit of prefix that this one is made of, with no host
            /// bit set, or none where the prefix is the family's width.
            #[must_use]
            pub fn halves(&self) -> Option<(Self, Self)> {
                if self.length == $width {
                    return None;
                }
                let first = self.network_bits();
                let bit: $int = 1 << ($width - self.length - 1);
                Some((
                    Self { address: $address::from(first), length: self.length + 1 },
                    Self { address: $address::from(first | bit), length: self.length + 1 },
                ))
            }
        }

        impl fmt::Display for $network {
            /// The address's text, `/` and the prefix length, padded as a `String` is.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut text = Stack::<49>::new();
                write!(text, "{}/{}", self.address, self.length)?;
                f.pad(text.as_str())
            }
        }

        impl FromStr for $network {
            type Err = NetworkParserError;

            fn from_str(text: &str) -> Result<Self, NetworkParserError> {
                Self::parse(text)
            }
        }

        #[doc = concat!("A reader of ", $family, " networks that holds them to zero host bits, and")]
        /// whose options limit the prefix length and what is admitted.
        ///
        /// | Option | Admits |
        /// |---|---|
        /// | `min_prefix` | a prefix length of at least this, 0 to the family's width |
        /// | `max_prefix` | a prefix length of at most this |
        /// | `within` | a subnet of one of the networks, which are not empty |
        /// | `excluding` | a network that overlaps none of them |
        ///
        /// The rule `zero_host_bits` is judged first, whatever the options, then each option in the
        /// order of the table, and the first that is broken is named. Each option is unset until
        /// it is given, and one given at its default is one left out. A list is a set: its
        /// networks are held without host bits, in order and without one that another holds.
        /// Options make no parser where a prefix bound is above the width, `min_prefix` is above
        /// `max_prefix`, or `within` is empty.
        ///
        /// Two parsers made of the same options, once resolved, are equal, and equal parsers
        /// answer every text alike.
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $parser {
            min_prefix: Option<u8>,
            max_prefix: Option<u8>,
            within: Option<Box<[$network]>>,
            excluding: Option<Box<[$network]>>,
        }

        #[doc = concat!("The options of an [`", stringify!($parser), "`], set one at a time. A setter")]
        /// that is called twice keeps the second.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[must_use]
        pub struct $builder {
            min_prefix: Option<u8>,
            max_prefix: Option<u8>,
            within: Option<Vec<$network>>,
            excluding: Option<Vec<$network>>,
        }

        impl $parser {
            /// The parser with no option set: it holds a network to zero host bits and to nothing
            /// more.
            pub const ANY: Self = Self {
                min_prefix: None,
                max_prefix: None,
                within: None,
                excluding: None,
            };

            /// Begins a parser whose options are set one at a time.
            pub const fn builder() -> $builder {
                $builder { min_prefix: None, max_prefix: None, within: None, excluding: None }
            }

            /// Reads the text to a network.
            ///
            /// # Errors
            ///
            /// The text is no network, or it is one that the rule or the options refuse.
            pub fn parse<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<$network, NetworkParserError> {
                let network = $network::parse(text)?;
                match self.violation(&network) {
                    Some(constraint) => Err(NetworkParserError::Constraint {
                constraint,
                bound: None,
            }),
                    None => Ok(network),
                }
            }

            /// Whether the text is one that [`parse`](Self::parse) reads.
            #[must_use]
            pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
                self.parse(text).is_ok()
            }

            /// The rule or the option that a network breaks, or none.
            #[must_use]
            pub fn violation(&self, network: &$network) -> Option<NetworkConstraint> {
                if !network.host_bits_are_zero() {
                    return Some(NetworkConstraint::ZeroHostBits);
                }
                if self.min_prefix.is_some_and(|least| network.length < least) {
                    return Some(NetworkConstraint::MinPrefix);
                }
                if self.max_prefix.is_some_and(|most| network.length > most) {
                    return Some(NetworkConstraint::MaxPrefix);
                }
                if let Some(within) = &self.within {
                    if !inside_network(within, network) {
                        return Some(NetworkConstraint::Within);
                    }
                }
                if let Some(excluding) = &self.excluding {
                    if overlaps_any(excluding, network) {
                        return Some(NetworkConstraint::Excluding);
                    }
                }
                None
            }
        }

        impl $builder {
            /// Admits a prefix length of at least this.
            pub const fn min_prefix(mut self, length: u8) -> Self {
                self.min_prefix = Some(length);
                self
            }

            /// Admits a prefix length of at most this.
            pub const fn max_prefix(mut self, length: u8) -> Self {
                self.max_prefix = Some(length);
                self
            }

            /// Admits a network that is a subnet of one of these.
            pub fn within(mut self, networks: &[$network]) -> Self {
                self.within = Some(networks.to_vec());
                self
            }

            /// Admits a network that overlaps none of these.
            pub fn excluding(mut self, networks: &[$network]) -> Self {
                self.excluding = Some(networks.to_vec());
                self
            }

            /// Makes the parser.
            ///
            /// # Errors
            ///
            /// Options make no parser in the cases that the parser's documentation lists. The
            /// error says which, and names the first it finds, in this order: `min_prefix`,
            /// `max_prefix`, the two together, `within`.
            pub fn build(self) -> Result<$parser, BuildError> {
                if self.min_prefix.is_some_and(|length| length > $width) {
                    return Err(BuildError(concat!("min_prefix is above the width, ", $width)));
                }
                if self.max_prefix.is_some_and(|length| length > $width) {
                    return Err(BuildError(concat!("max_prefix is above the width, ", $width)));
                }
                if let (Some(least), Some(most)) = (self.min_prefix, self.max_prefix) {
                    if least > most {
                        return Err(BuildError("min_prefix is above max_prefix"));
                    }
                }
                if self.within.as_ref().is_some_and(Vec::is_empty) {
                    return Err(BuildError("within is empty, which admits no network"));
                }
                Ok($parser {
                    min_prefix: self.min_prefix.filter(|&length| length != 0),
                    max_prefix: self.max_prefix.filter(|&length| length != $width),
                    within: self.within.map(|networks| canonical(&networks, false)),
                    excluding: wanted(self.excluding.map(|networks| canonical(&networks, true))),
                })
            }
        }
    };
}

family!(
    Ipv4Network,
    Ipv4NetworkParser,
    Ipv4NetworkParserBuilder,
    Ipv4Addr,
    u32,
    32,
    "IPv4",
    |t: &[u8], to: usize| {
        let mut octets = [0u8; 4];
        scan_ipv4(t, 0, to, 0, &mut octets).map(|()| Ipv4Addr::from(octets))
    },
    "```\nuse ltr8_internet::Ipv4Network;\n\nlet network = Ipv4Network::parse(\"10.0.0.1/8\")?;\nassert_eq!(network.to_string(), \"10.0.0.1/8\");\nassert!(!network.host_bits_are_zero());\n# Ok::<(), ltr8_internet::NetworkParserError>(())\n```"
);
family!(
    Ipv6Network,
    Ipv6NetworkParser,
    Ipv6NetworkParserBuilder,
    Ipv6Addr,
    u128,
    128,
    "IPv6",
    |t: &[u8], to: usize| scan_ipv6(t, 0, to).map(Ipv6Addr::from),
    "```\nuse ltr8_internet::Ipv6Network;\n\nlet network = Ipv6Network::parse(\"2001:DB8::/32\")?;\nassert_eq!(network.to_string(), \"2001:db8::/32\");\n# Ok::<(), ltr8_internet::NetworkParserError>(())\n```"
);
