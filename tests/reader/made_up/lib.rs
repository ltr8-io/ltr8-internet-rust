//! A made-up library of no formats, for the reader's own tests: functions alone, each a question
//! of a text or of octets, as a port of a library of functions is. Its refusals are those of a
//! library of the family, and one of them counts its index in UTF-16 units.

use std::error::Error;
use std::fmt;

/// Why a text is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// An octet that begins no sequence of UTF-8.
    InvalidStart,
    /// Octets that end inside a sequence.
    Truncated,
    /// A digit, where the text is to hold none.
    Digit,
}

/// A refusal: a reason and an index, and nothing of the text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TextError {
    /// The text is not of the form asked, at `index`: an octet's of octets, and a UTF-16 unit's
    /// of a text.
    Syntax { reason: Reason, index: usize },
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TextError::Syntax { reason, index } => {
                write!(f, "the text is refused for {reason:?} at {index}")
            }
        }
    }
}

impl Error for TextError {}

/// How many ASCII letters a text holds.
pub fn letters(text: &str) -> u64 {
    text.bytes().filter(u8::is_ascii_alphabetic).count() as u64
}

/// Whether a text holds more than `max` ASCII letters.
pub fn letters_more_than(text: &str, max: i64) -> bool {
    i64::try_from(letters(text)).map_or(true, |n| n > max)
}

/// The text octets encode, where they are UTF-8.
pub fn utf8_text(octets: &[u8]) -> Result<&str, TextError> {
    std::str::from_utf8(octets).map_err(|e| {
        let index = e.valid_up_to();
        let reason = match e.error_len() {
            None => Reason::Truncated,
            Some(_) => Reason::InvalidStart,
        };
        TextError::Syntax { reason, index }
    })
}

/// The text, where it holds no ASCII digit; or refused at the first, by its UTF-16 index.
pub fn digit_free(text: &str) -> Result<&str, TextError> {
    let mut units = 0;
    for c in text.chars() {
        if c.is_ascii_digit() {
            return Err(TextError::Syntax {
                reason: Reason::Digit,
                index: units,
            });
        }
        units += c.len_utf16();
    }
    Ok(text)
}
