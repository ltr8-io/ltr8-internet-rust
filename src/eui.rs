//! EUI-48 and EUI-64 addresses, as RFC 9542 section 1.1 writes them. Rust has no type for one, so
//! the value is the array of its octets.

use alloc::string::String;
use core::error::Error;
use core::fmt;

use crate::error::{at, code_enum};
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

/// A text refused as an EUI.
///
/// The variant is `#[non_exhaustive]`, so that a member can be added to it and another variant to
/// the enum, and a program cannot make one:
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
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{EuiError, EuiReason};
/// fn f(error: EuiError) -> (EuiReason, usize) {
///     match error {
///         EuiError::Syntax { reason, index, .. } => (reason, index),
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EuiError {
    /// The text is no EUI.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: EuiReason,
        /// Where, in bytes from the start of what was read.
        index: usize,
    },
}

impl fmt::Display for EuiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
        }
    }
}

impl Error for EuiError {}

/// Reads the octets of `N` pairs of hexadecimal digits of either case, separated by `-` throughout
/// or by `:` throughout.
fn scan<const N: usize>(t: &[u8]) -> Result<[u8; N], EuiError> {
    let length = N * 3 - 1;
    let fault = |reason, index| EuiError::Syntax { reason, index };
    let mut separator = 0u8;
    for (i, &c) in t.iter().take(length).enumerate() {
        if i % 3 == 2 {
            let wrong = if i == 2 {
                c != b':' && c != b'-'
            } else {
                c != separator
            };
            if wrong {
                return Err(fault(EuiReason::Separator, i));
            }
            separator = c;
        } else if hex_value(c) > 15 {
            return Err(fault(EuiReason::Digit, i));
        }
    }
    if t.len() != length {
        return Err(fault(EuiReason::Length, t.len().min(length)));
    }
    let mut octets = [0u8; N];
    for (at, octet) in octets.iter_mut().enumerate() {
        *octet = (hex_value(t[at * 3]) << 4) | hex_value(t[at * 3 + 1]);
    }
    Ok(octets)
}

/// Reads an EUI-48: six octets, each of two hexadecimal digits of either case, separated by `-`
/// throughout or, as the library's choice, `:` throughout.
///
/// # Errors
///
/// The text is no EUI-48, with the [`EuiReason`] and the index of the first character that is
/// wrong.
///
/// ```
/// use ltr8_internet::{eui48_text, parse_eui48};
///
/// let octets = parse_eui48("00:00:5e:00:53:00")?;
/// assert_eq!(eui48_text(&octets), "00-00-5E-00-53-00");
/// # Ok::<(), ltr8_internet::EuiError>(())
/// ```
pub fn parse_eui48<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<[u8; 6], EuiError> {
    scan(text.as_ref())
}

/// Reads an EUI-64: eight octets, written as an EUI-48 is.
///
/// # Errors
///
/// The text is no EUI-64, with the [`EuiReason`] and the index of the first character that is
/// wrong.
pub fn parse_eui64<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<[u8; 8], EuiError> {
    scan(text.as_ref())
}

/// Whether the text is an EUI-48.
#[must_use]
pub fn is_eui48<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
    parse_eui48(text).is_ok()
}

/// Whether the text is an EUI-64.
#[must_use]
pub fn is_eui64<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
    parse_eui64(text).is_ok()
}

/// The text of the octets in RFC 9542 section 1.1's form: two upper-case hexadecimal digits an
/// octet, separated by `-`. It is made in one allocation of its size.
fn write<const N: usize>(octets: &[u8; N]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::with_capacity(N * 3 - 1);
    for (at, octet) in octets.iter().enumerate() {
        if at > 0 {
            text.push('-');
        }
        text.push(char::from(DIGITS[usize::from(octet >> 4)]));
        text.push(char::from(DIGITS[usize::from(octet & 15)]));
    }
    text
}

/// The text of an EUI-48 in RFC 9542 section 1.1's form: `00-00-5E-00-53-00`.
#[must_use]
pub fn eui48_text(octets: &[u8; 6]) -> String {
    write(octets)
}

/// The text of an EUI-64 in RFC 9542 section 1.1's form.
#[must_use]
pub fn eui64_text(octets: &[u8; 8]) -> String {
    write(octets)
}
