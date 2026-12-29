//! CIDR networks of IPv4 (RFC 4632) and of IPv6 (RFC 4291 section 2.3): an address and a prefix
//! length, whose host bits are kept as they were written. Rust's standard library has no type for
//! one.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Write as _};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use crate::address::{AddressReason, append_address, judged_str, scan_ipv4, scan_ipv6};
use crate::error::{BuildError, UnwritableReason, at, code_enum};
use crate::sink::Sink;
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
    /// The option that a network breaks, in the order in which they are judged, after the rule
    /// that its host bits are zero, which is [`NetworkParserError::HostBits`].
    NetworkConstraint, name, "option" {
        /// The prefix length is below `min_prefix`. A bound: [`NetworkParserError::Bound`].
        MinPrefix = "min_prefix" => "the prefix length is below min_prefix",
        /// The prefix length is above `max_prefix`. A bound: [`NetworkParserError::Bound`].
        MaxPrefix = "max_prefix" => "the prefix length is above max_prefix",
        /// The network is a subnet of none of `within`.
        Within = "within" => "the network is a subnet of none of the networks of within",
        /// The network overlaps one of `excluding`.
        Excluding = "excluding" => "the network overlaps one of the networks of excluding",
    }
}

/// A text refused as a network, or a network that a format's rule and options refuse, or one it
/// has no text for: what every read and write of an [`Ipv4NetworkFormat`] and an
/// [`Ipv6NetworkFormat`] answers when it refuses.
///
/// It holds nothing of the text or of the network, so it is safe to log: a reason and an index,
/// which bound and the bound, or which option. Every variant is `#[non_exhaustive]`, so that a
/// member can be added to it, and a program cannot make one:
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
/// use ltr8_internet::{NetworkConstraint, NetworkParserError, NetworkReason};
/// fn f(error: NetworkParserError) -> Option<(NetworkReason, usize)> {
///     match error {
///         NetworkParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         NetworkParserError::HostBits { .. } => None,
///         NetworkParserError::Bound { constraint: NetworkConstraint::MinPrefix, .. } => None,
///         NetworkParserError::Constraint { .. } => None,
///         NetworkParserError::Unwritable { .. } => None,
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{NetworkParserError, NetworkReason};
/// fn f(error: NetworkParserError) -> Option<(NetworkReason, usize)> {
///     match error {
///         NetworkParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         NetworkParserError::HostBits { .. } => None,
///         NetworkParserError::Bound { .. } => None,
///         NetworkParserError::Constraint { .. } => None,
///         NetworkParserError::Unwritable { .. } => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetworkParserError {
    /// The text is no network.
    ///
    /// A read gives it, and a write of a text (`write_str`), which judges the text as a read does.
    /// A write of a network or of its parts never gives it.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: NetworkReason,
        /// Where, in bytes from the start of the text given, which stands before a character.
        index: usize,
    },
    /// A bit past the prefix is set, which a format refuses whatever its options: the rule
    /// `zero_host_bits`, judged before every option.
    #[non_exhaustive]
    HostBits {},
    /// The prefix length is outside a bound of the format: `min_prefix` or `max_prefix`.
    #[non_exhaustive]
    Bound {
        /// Which bound: [`NetworkConstraint::MinPrefix`] or [`NetworkConstraint::MaxPrefix`].
        constraint: NetworkConstraint,
        /// The format's bound, in bits: its figure, and nothing of the text.
        bound: u8,
    },
    /// The network is one that `within` or `excluding` refuses.
    #[non_exhaustive]
    Constraint {
        /// Which option: [`NetworkConstraint::Within`] or [`NetworkConstraint::Excluding`].
        constraint: NetworkConstraint,
    },
    /// Parts given to a write that make no network, and so have no text: a prefix length above
    /// the width. Only a write of parts gives it; no read does, and no write of a network.
    #[non_exhaustive]
    Unwritable {
        /// What is wrong: [`UnwritableReason::PrefixLength`].
        reason: UnwritableReason,
    },
}

impl fmt::Display for NetworkParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::HostBits {} => f.write_str("the network has a host bit set"),
            Self::Bound { constraint, .. } | Self::Constraint { constraint } => {
                write!(f, "the {} option refuses it", constraint.name())
            }
            Self::Unwritable { reason } => write!(f, "{reason}"),
        }
    }
}

impl Error for NetworkParserError {}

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
        $network:ident, $format:ident, $builder:ident, $address:ident, $int:ident, $width:literal,
        $family:literal, $scan:expr, $examples:literal
    ) => {
        #[doc = concat!("A network of ", $family, ": an address and a prefix length. Its host bits")]
        /// are kept as they were written, so `10.0.0.1/8` is a network that is not `10.0.0.0/8`,
        /// and a format holds a network to zero host bits where its caller wants that.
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

        #[doc = concat!("Reads and writes an ", $family, " network, held to zero host bits, under options")]
        /// that limit the prefix length and what is admitted: one value for both directions.
        ///
        /// | Option | Admits |
        /// |---|---|
        /// | `min_prefix` | a prefix length of at least this, 0 to the family's width |
        /// | `max_prefix` | a prefix length of at most this |
        /// | `within` | a subnet of one of the networks, which are not empty |
        /// | `excluding` | a network that overlaps none of them |
        ///
        /// The rule that the host bits are zero is judged first, whatever the options, as
        /// [`NetworkParserError::HostBits`]; then the prefix bounds, as
        /// [`NetworkParserError::Bound`]; then the lists, as [`NetworkParserError::Constraint`],
        /// each in the order of the table, and the first that is broken is named. A write of a
        /// network is held to the rule and the options as a read is. Each option is unset until it
        /// is given, and one given at its default is one left out. A list is a set: its networks
        /// are held without host bits, in order and without one that another holds. Options make
        /// no format where a prefix bound is above the width, `min_prefix` is above `max_prefix`,
        /// or `within` is empty.
        ///
        /// A write spells a network as its address's one spelling, `/` and the prefix length in
        #[doc = concat!("decimal, as `Display` does. [`", stringify!($network), "::parse`] and `Display`, which")]
        /// admit and write host bits, stay beside the format.
        ///
        /// Two formats made of the same options, once resolved, are equal, and equal formats
        /// answer every text alike.
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $format {
            min_prefix: Option<u8>,
            max_prefix: Option<u8>,
            within: Option<Box<[$network]>>,
            excluding: Option<Box<[$network]>>,
        }

        #[doc = concat!("The options of an [`", stringify!($format), "`], set one at a time. A setter")]
        /// that is called twice keeps the second.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[must_use]
        pub struct $builder {
            min_prefix: Option<u8>,
            max_prefix: Option<u8>,
            within: Option<Vec<$network>>,
            excluding: Option<Vec<$network>>,
        }

        impl $format {
            /// The format with no option set: it holds a network to zero host bits and to nothing
            /// more.
            pub const STANDARD: Self = Self {
                min_prefix: None,
                max_prefix: None,
                within: None,
                excluding: None,
            };

            /// Begins a format whose options are set one at a time.
            pub const fn builder() -> $builder {
                $builder { min_prefix: None, max_prefix: None, within: None, excluding: None }
            }

            /// The least prefix length the format admits, in force: 0 where `min_prefix` is not
            /// set.
            #[must_use]
            pub const fn min_prefix(&self) -> u8 {
                match self.min_prefix {
                    Some(length) => length,
                    None => 0,
                }
            }

            /// The greatest prefix length the format admits, in force: the width where
            /// `max_prefix` is not set.
            #[must_use]
            pub const fn max_prefix(&self) -> u8 {
                match self.max_prefix {
                    Some(length) => length,
                    None => $width,
                }
            }

            /// The networks of `within`, as the format holds them: without host bits, in order and
            /// without one that another holds. `None` where it is not set.
            #[must_use]
            pub fn within(&self) -> Option<&[$network]> {
                self.within.as_deref()
            }

            /// The networks of `excluding`, held without host bits, in order, without one that
            /// another holds and with two halves of a network as the network. `None` where it is
            /// not set or is empty.
            #[must_use]
            pub fn excluding(&self) -> Option<&[$network]> {
                self.excluding.as_deref()
            }

            fn judge(&self, t: &[u8]) -> Result<$network, NetworkParserError> {
                let network = $network::parse(t)?;
                self.held(&network)?;
                Ok(network)
            }

            /// Holds a network to the rule and to the options, in their order.
            fn held(&self, network: &$network) -> Result<(), NetworkParserError> {
                if !network.host_bits_are_zero() {
                    return Err(NetworkParserError::HostBits {});
                }
                if let Some(least) = self.min_prefix.filter(|&least| network.length < least) {
                    return Err(NetworkParserError::Bound {
                        constraint: NetworkConstraint::MinPrefix,
                        bound: least,
                    });
                }
                if let Some(most) = self.max_prefix.filter(|&most| network.length > most) {
                    return Err(NetworkParserError::Bound {
                        constraint: NetworkConstraint::MaxPrefix,
                        bound: most,
                    });
                }
                let constraint = if self.within.as_ref().is_some_and(|within| !inside_network(within, network)) {
                    NetworkConstraint::Within
                } else if self.excluding.as_ref().is_some_and(|excluding| overlaps_any(excluding, network)) {
                    NetworkConstraint::Excluding
                } else {
                    return Ok(());
                };
                Err(NetworkParserError::Constraint { constraint })
            }

            /// Reads the text to a network.
            ///
            /// A text is anything that gives its bytes, and an index counts bytes from the start of
            /// the text given, a slice of a larger one among them.
            ///
            /// # Errors
            ///
            /// The text is no network, with the [`NetworkReason`] and its index, or it is one that
            /// the rule or the options refuse.
            pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<$network, NetworkParserError> {
                self.judge(text.as_ref())
            }

            /// What [`read`](Self::read) answers, or `None` where it refuses.
            #[must_use]
            pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<$network> {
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
            ) -> Result<&'t str, NetworkParserError> {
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
            #[doc = concat!("bits, a `", stringify!($int), "` the first octet the highest, and the prefix")]
            /// length. The function is called once, after the text is judged by the rule and every
            /// option, and never for a text refused.
            ///
            /// # Errors
            ///
            /// Those of [`read`](Self::read).
            pub fn read_value<V, T: AsRef<[u8]> + ?Sized>(
                &self,
                text: &T,
                value: impl FnOnce($int, u8) -> V,
            ) -> Result<V, NetworkParserError> {
                self.judge(text.as_ref())
                    .map(|network| value($int::from(network.address), network.length))
            }

            /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls
            /// the function only for a text it reads.
            pub fn try_read_value<V, T: AsRef<[u8]> + ?Sized>(
                &self,
                text: &T,
                value: impl FnOnce($int, u8) -> V,
            ) -> Option<V> {
                self.try_read(text)
                    .map(|network| value($int::from(network.address), network.length))
            }

            /// Whether [`read`](Self::read) reads the text. It makes no error and allocates
            /// nothing.
            #[must_use]
            pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
                self.judge(text.as_ref()).is_ok()
            }

            /// Appends the network as its address's one spelling, `/` and the prefix length, which
            /// the format's [`read`](Self::read) gives back as an equal network.
            ///
            /// # Errors
            ///
            /// The rule or the options refuse the network, as a read of it refuses it. Nothing is
            /// appended.
            pub fn write<S: Sink>(&self, sink: &mut S, network: $network) -> Result<(), NetworkParserError> {
                self.held(&network)?;
                append_address(sink, network.address);
                sink.append_ascii(b'/');
                let mut digits = Stack::<3>::new();
                let _ = write!(digits, "{}", network.length);
                sink.append(digits.as_str());
                Ok(())
            }

            /// Appends the network of these bits and this prefix length, as
            /// [`write`](Self::write) appends it, so that what [`read_value`](Self::read_value)
            /// hands goes both ways.
            ///
            /// # Errors
            ///
            #[doc = concat!("The prefix length is above ", stringify!($width), ", which no network")]
            /// holds: [`NetworkParserError::Unwritable`] with [`UnwritableReason::PrefixLength`].
            /// Then those of [`write`](Self::write). Nothing is appended.
            pub fn write_parts<S: Sink>(
                &self,
                sink: &mut S,
                bits: $int,
                prefix_length: u8,
            ) -> Result<(), NetworkParserError> {
                let network = $network::new($address::from(bits), prefix_length).map_err(|_| {
                    NetworkParserError::Unwritable { reason: UnwritableReason::PrefixLength }
                })?;
                self.write(sink, network)
            }

            /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a
            /// text read and written goes both ways unchanged under every option.
            ///
            /// # Errors
            ///
            /// Those of [`read`](Self::read) of the text. Nothing is appended.
            pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), NetworkParserError> {
                self.judge(text.as_bytes())?;
                sink.append(text);
                Ok(())
            }

            /// Whether [`write`](Self::write) writes the network. It spells nothing and allocates
            /// nothing.
            #[must_use]
            pub fn is_writable(&self, network: $network) -> bool {
                self.held(&network).is_ok()
            }

            /// Whether [`write_parts`](Self::write_parts) writes the network of these parts.
            #[must_use]
            pub fn is_writable_parts(&self, bits: $int, prefix_length: u8) -> bool {
                $network::new($address::from(bits), prefix_length)
                    .is_ok_and(|network| self.is_writable(network))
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

            /// Makes the format.
            ///
            /// # Errors
            ///
            /// Options make no format in the cases that the format's documentation lists. The
            /// error says which, and names the first it finds, in this order: `min_prefix`,
            /// `max_prefix`, the two together, `within`.
            pub fn build(self) -> Result<$format, BuildError> {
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
                Ok($format {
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
    Ipv4NetworkFormat,
    Ipv4NetworkFormatBuilder,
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
    Ipv6NetworkFormat,
    Ipv6NetworkFormatBuilder,
    Ipv6Addr,
    u128,
    128,
    "IPv6",
    |t: &[u8], to: usize| scan_ipv6(t, 0, to).map(Ipv6Addr::from),
    "```\nuse ltr8_internet::Ipv6Network;\n\nlet network = Ipv6Network::parse(\"2001:DB8::/32\")?;\nassert_eq!(network.to_string(), \"2001:db8::/32\");\n# Ok::<(), ltr8_internet::NetworkParserError>(())\n```"
);
