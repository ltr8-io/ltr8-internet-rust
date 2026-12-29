//! EUI-48 and EUI-64 addresses, as RFC 9542 section 1.1 writes them. Rust has no type for one, so
//! the value is its octets, or a `u64` of them, the first the highest.

use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::str;

use crate::error::{UnwritableReason, at, code_enum};
use crate::sink::Sink;
use crate::sink::sealed::Append;
use crate::text::hex_value;

code_enum! {
    /// Why a text is refused as an EUI. Each character up to the form's length, 17 or 23, is
    /// judged from the left, then the length.
    EuiReason, code, "reason" {
        /// Something other than a hexadecimal digit where one belongs. The index is that character.
        Digit = "DIGIT" => "a character that is no hexadecimal digit where one belongs",
        /// In the third place, other than `-` or `:`, and later other than the third place's. The
        /// index is that character.
        Separator = "SEPARATOR" => "a character that is no separator, or not the first one's",
        /// The text is shorter or longer than the form. The index is its length, or the character
        /// after the form.
        Length = "LENGTH" => "a text that is shorter or longer than the form",
    }
}

/// A text refused as an EUI, or a value that a format has no text for.
///
/// It holds nothing of the text or of the value, so it is safe to log. The variants are
/// `#[non_exhaustive]`, so that a member can be added to either and another variant to the enum,
/// and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{EuiError, EuiReason};
/// let _ = EuiError::Syntax { reason: EuiReason::Length, index: 0 };
/// ```
///
/// ```
/// use ltr8_internet::{EuiError, EuiReason};
/// fn f(error: EuiError) -> Option<(EuiReason, usize)> {
///     match error {
///         EuiError::Syntax { reason, index, .. } => Some((reason, index)),
///         EuiError::Unwritable { .. } => None,
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{EuiError, EuiReason};
/// fn f(error: EuiError) -> Option<(EuiReason, usize)> {
///     match error {
///         EuiError::Syntax { reason, index, .. } => Some((reason, index)),
///         EuiError::Unwritable { .. } => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EuiError {
    /// The text is no EUI of the format's width.
    ///
    /// A read gives it, and a write of a text ([`write_str`](EuiFormat::write_str)), which judges
    /// the text as a read does. A write of a value never gives it.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: EuiReason,
        /// Where, in bytes from the start of the text given.
        index: usize,
    },
    /// A value given to a write that is of another width than the format's, and so has no text in
    /// its form. Only a write of a value gives it; no read does.
    #[non_exhaustive]
    Unwritable {
        /// What is wrong with the value: [`UnwritableReason::EuiWidth`].
        reason: UnwritableReason,
    },
}

impl fmt::Display for EuiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::Unwritable { reason } => write!(f, "{reason}"),
        }
    }
}

impl Error for EuiError {}

/// The width of an EUI that a format reads and writes.
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::EuiWidth;
/// fn f(width: EuiWidth) -> u8 {
///     match width {
///         EuiWidth::Eui48 => 0,
///         EuiWidth::Eui64 => 1,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::EuiWidth;
/// fn f(width: EuiWidth) -> u8 {
///     match width {
///         EuiWidth::Eui48 => 0,
///         EuiWidth::Eui64 => 1,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum EuiWidth {
    /// Six octets, written in 17 characters: `00-00-5E-00-53-00`.
    #[default]
    Eui48,
    /// Eight octets, written in 23 characters.
    Eui64,
}

impl EuiWidth {
    /// The width in bits: 48 or 64.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Eui48 => 48,
            Self::Eui64 => 64,
        }
    }

    const fn octets(self) -> usize {
        match self {
            Self::Eui48 => 6,
            Self::Eui64 => 8,
        }
    }
}

type Fault = (EuiReason, usize);

/// Reads `octets` pairs of hexadecimal digits of either case, separated by `-` throughout or by
/// `:` throughout, to their number, the first pair the highest.
fn scan(t: &[u8], octets: usize) -> Result<u64, Fault> {
    let length = octets * 3 - 1;
    let mut separator = 0u8;
    for (i, &c) in t.iter().take(length).enumerate() {
        if i % 3 == 2 {
            let wrong = if i == 2 {
                c != b':' && c != b'-'
            } else {
                c != separator
            };
            if wrong {
                return Err((EuiReason::Separator, i));
            }
            separator = c;
        } else if hex_value(c) > 15 {
            return Err((EuiReason::Digit, i));
        }
    }
    if t.len() != length {
        return Err((EuiReason::Length, t.len().min(length)));
    }
    let mut number = 0u64;
    for at in 0..octets {
        number = (number << 8) | u64::from((hex_value(t[at * 3]) << 4) | hex_value(t[at * 3 + 1]));
    }
    Ok(number)
}

fn syntax((reason, index): Fault) -> EuiError {
    EuiError::Syntax { reason, index }
}

const fn unwritable() -> EuiError {
    EuiError::Unwritable {
        reason: UnwritableReason::EuiWidth,
    }
}

/// Reads and writes an EUI-48 or an EUI-64 as RFC 9542 section 1.1 writes it, under one width:
/// one immutable value for both directions.
///
/// A read admits two hexadecimal digits of either case an octet, separated by `-` throughout or,
/// as the library's choice, `:` throughout. A write spells each octet in two upper-case digits,
/// separated by `-`, the one spelling of RFC 9542: `00-00-5E-00-53-00`. Two texts are the same
/// EUI where their octets are, so `00:1a:2b:3c:4d:5e` and `00-1A-2B-3C-4D-5E` are one.
///
/// [`STANDARD`](Self::STANDARD) reads and writes an EUI-48, and
/// [`new`](Self::new) or [`builder`](Self::builder) makes the format of either width. A format is
/// `Copy`, `Send` and `Sync`, holds nothing of what it read, and has `const` construction.
///
/// ```
/// use ltr8_internet::{EuiFormat, EuiWidth};
///
/// let octets = EuiFormat::STANDARD.read("00:00:5e:00:53:01")?;
/// assert_eq!(octets, [0, 0, 0x5E, 0, 0x53, 1]);
/// let mut text = String::new();
/// EuiFormat::STANDARD.write(&mut text, &octets)?;
/// assert_eq!(text, "00-00-5E-00-53-01");
///
/// const EUI64: EuiFormat = EuiFormat::new(EuiWidth::Eui64);
/// let number = EUI64.read_u64("02-00-5E-10-00-00-00-01")?;
/// assert_eq!(number, 0x0200_5E10_0000_0001);
/// let mut text = String::new();
/// EUI64.write_parts(&mut text, number)?;
/// assert_eq!(text, "02-00-5E-10-00-00-00-01");
/// # Ok::<(), ltr8_internet::EuiError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EuiFormat {
    width: EuiWidth,
}

/// The options of an [`EuiFormat`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct EuiFormatBuilder {
    width: EuiWidth,
}

impl EuiFormat {
    /// The format of an EUI-48.
    pub const STANDARD: Self = Self::new(EuiWidth::Eui48);

    /// The format of an EUI of this width.
    #[must_use]
    pub const fn new(width: EuiWidth) -> Self {
        Self { width }
    }

    /// Begins a format whose options are set one at a time, of an EUI-48 unless
    /// [`width`](EuiFormatBuilder::width) says otherwise.
    pub const fn builder() -> EuiFormatBuilder {
        EuiFormatBuilder {
            width: EuiWidth::Eui48,
        }
    }

    /// The width the format reads and writes.
    #[must_use]
    pub const fn width(&self) -> EuiWidth {
        self.width
    }

    fn judge(&self, text: &[u8]) -> Result<u64, Fault> {
        scan(text, self.width.octets())
    }

    /// Reads the text to the EUI's octets, six or eight, in one allocation of their size.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes. A range of a larger text is read from a slice of it, and an index counts
    /// from the slice's start.
    ///
    /// # Errors
    ///
    /// The text is no EUI of the format's width, with the [`EuiReason`] and the index of the first
    /// character that is wrong.
    pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<Vec<u8>, EuiError> {
        self.read_u64(text).map(|number| self.octets_of(number))
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error, and
    /// allocates nothing for a text it refuses.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<Vec<u8>> {
        self.try_read_u64(text).map(|number| self.octets_of(number))
    }

    /// Reads the text to the EUI's octets as a number, the first octet the highest: an EUI-48 is
    /// below 2^48. It allocates nothing.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_u64<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<u64, EuiError> {
        self.judge(text.as_ref()).map_err(syntax)
    }

    /// What [`read_u64`](Self::read_u64) answers, or `None` where it refuses. It makes no error.
    #[must_use]
    pub fn try_read_u64<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<u64> {
        self.judge(text.as_ref()).ok()
    }

    /// Reads the text and answers it as it was given, borrowed: a text that [`read`](Self::read)
    /// reads, refused where `read` refuses it, with the same error.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Result<&'t str, EuiError> {
        let text = text.as_ref();
        self.judge(text).map_err(syntax)?;
        Ok(judged_str(text))
    }

    /// What [`read_str`](Self::read_str) answers, or `None` where it refuses. It makes no error.
    #[must_use]
    pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
        let text = text.as_ref();
        self.judge(text).ok()?;
        Some(judged_str(text))
    }

    /// Reads the text and answers what the caller's function makes of the EUI's number, which
    /// [`read_u64`](Self::read_u64) answers. The function is called once, after the text is judged,
    /// and never for a text refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &T,
        value: impl FnOnce(u64) -> V,
    ) -> Result<V, EuiError> {
        self.read_u64(text).map(value)
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It makes no
    /// error, and calls the function only for a text it reads.
    pub fn try_read_value<V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &T,
        value: impl FnOnce(u64) -> V,
    ) -> Option<V> {
        self.try_read_u64(text).map(value)
    }

    /// Whether [`read`](Self::read) reads the text. It makes no value and no error, and allocates
    /// nothing.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.judge(text.as_ref()).is_ok()
    }

    /// Appends the EUI of these octets in RFC 9542's spelling: two upper-case hexadecimal digits
    /// an octet, separated by `-`. The format's [`read`](Self::read) of what it appends answers the
    /// same octets.
    ///
    /// # Errors
    ///
    /// The octets are not six, or eight for an EUI-64: [`EuiError::Unwritable`] with
    /// [`UnwritableReason::EuiWidth`]. Nothing is appended.
    pub fn write<S: Sink>(&self, sink: &mut S, octets: &[u8]) -> Result<(), EuiError> {
        if !self.is_writable(octets) {
            return Err(unwritable());
        }
        let number = octets
            .iter()
            .fold(0u64, |number, &octet| (number << 8) | u64::from(octet));
        self.append(sink, number);
        Ok(())
    }

    /// Appends the EUI of this number, the first octet the highest, as [`write`](Self::write)
    /// appends its octets, so that what [`read_value`](Self::read_value) hands goes both ways.
    ///
    /// # Errors
    ///
    /// The number is an EUI-48's that has a bit set above the 48th, which no EUI-48 holds:
    /// [`EuiError::Unwritable`] with [`UnwritableReason::EuiWidth`]. Nothing is appended.
    pub fn write_parts<S: Sink>(&self, sink: &mut S, address: u64) -> Result<(), EuiError> {
        if !self.is_writable_parts(address) {
            return Err(unwritable());
        }
        self.append(sink, address);
        Ok(())
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text, its index into the text given. Nothing is
    /// appended.
    pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), EuiError> {
        self.judge(text.as_bytes()).map_err(syntax)?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the octets. It spells nothing and allocates nothing.
    #[must_use]
    pub const fn is_writable(&self, octets: &[u8]) -> bool {
        octets.len() == self.width.octets()
    }

    /// Whether [`write_parts`](Self::write_parts) writes the number.
    #[must_use]
    pub const fn is_writable_parts(&self, address: u64) -> bool {
        match self.width {
            EuiWidth::Eui48 => address >> 48 == 0,
            EuiWidth::Eui64 => true,
        }
    }

    /// Whether [`write_str`](Self::write_str) writes the text, which is where
    /// [`is_valid`](Self::is_valid) is true.
    #[must_use]
    pub fn is_writable_str(&self, text: &str) -> bool {
        self.is_valid(text)
    }

    fn octets_of(&self, number: u64) -> Vec<u8> {
        number.to_be_bytes()[8 - self.width.octets()..].to_vec()
    }

    fn append<S: Append + ?Sized>(&self, sink: &mut S, number: u64) {
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let octets = self.width.octets();
        sink.reserve_bytes(octets * 3 - 1);
        for at in 0..octets {
            if at > 0 {
                sink.append_ascii(b'-');
            }
            let octet = (number >> (8 * (octets - 1 - at))) as u8;
            sink.append_ascii(DIGITS[usize::from(octet >> 4)]);
            sink.append_ascii(DIGITS[usize::from(octet & 15)]);
        }
    }
}

impl EuiFormatBuilder {
    /// Reads and writes an EUI of this width: an EUI-48, which is where it is not set, or an
    /// EUI-64.
    pub const fn width(mut self, width: EuiWidth) -> Self {
        self.width = width;
        self
    }

    /// Makes the format.
    ///
    /// # Errors
    ///
    /// None: every width makes a format. It is a `Result` so that a format is made as every other
    /// is, and an option that makes none can be added.
    pub const fn build(self) -> Result<EuiFormat, crate::BuildError> {
        Ok(EuiFormat { width: self.width })
    }
}

/// The judged text as a `str`. A judged EUI is ASCII.
fn judged_str(text: &[u8]) -> &str {
    str::from_utf8(text).unwrap_or("")
}
