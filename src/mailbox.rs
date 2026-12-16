//! A mailbox, `local-part "@" domain`: an SMTP mailbox by the owner's ruling. The local part is RFC
//! 5322 section 3.2.3's `dot-atom-text` of at most 64 octets (RFC 5321 section 4.5.3.1.1), and the
//! domain is a host name of ASCII, or with RFC 6531's option a host name beyond it. Quoted local
//! parts, comments, folding white space, obsolete forms and address literals are refused.

use alloc::boxed::Box;
use core::error::Error;
use core::fmt;
use core::str::FromStr;

use ltr8_unicode_units::{is_longer_than_code_points_bytes, is_shorter_than_code_points_bytes};

use crate::error::{BuildError, code_enum, refusal_error};
use crate::host_name::{self, Forms};
use crate::text::{Chars, is_surrogate};

code_enum! {
    /// Why a text is refused as a mailbox, judged in this order: the local part from the left up to
    /// the first `@`, then `MISSING_AT`, `LOCAL_PART_TOO_LONG` and `EMPTY_DOMAIN`, a second `@`, a
    /// character beyond ASCII in the domain where it is refused, and the domain as a host name.
    MailboxReason, code, "reason" {
        /// No `@`. The index is the text's length.
        MissingAt = "MISSING_AT" => "no at sign",
        /// A second `@`. The index is it.
        SecondAt = "SECOND_AT" => "a second at sign",
        /// An `@` first. The index is 0.
        EmptyLocalPart = "EMPTY_LOCAL_PART" => "an empty local part",
        /// Nothing after the `@`. The index is the text's length.
        EmptyDomain = "EMPTY_DOMAIN" => "an empty domain",
        /// A `.` first, after another `.` or before the `@`, or a `.` last. The index is that
        /// `.`, the `@`, or the text's length.
        EmptyAtom = "EMPTY_ATOM" => "an empty atom",
        /// A character that is no `atext`, `.` or `@` in the local part, or in a dot-atom domain,
        /// or a character beyond ASCII in a domain where that is refused. The index is that
        /// character.
        Character = "CHARACTER" => "a character that no mailbox holds here",
        /// A local part of more than 64 octets. It has no index.
        LocalPartTooLong = "LOCAL_PART_TOO_LONG" => "a local part of more than 64 octets",
        /// A domain that is no host name. The index is the host name's own refusal's, counted from
        /// the text's start.
        Domain = "DOMAIN" => "a domain that is no host name",
        /// A domain of more than 253 octets as A-labels. It has no index.
        DomainTooLong = "DOMAIN_TOO_LONG" => "a domain of more than 253 octets as A-labels",
    }
}

code_enum! {
    /// The option that a mailbox's text breaks: its length's alone.
    MailboxConstraint, name, "option" {
        /// The text is shorter than `min_length`.
        MinLength = "min_length" => "the text is shorter than min_length",
        /// The text is longer than `max_length`, which is 1,024 with `allow_dot_atom_domain` where
        /// it is not set.
        MaxLength = "max_length" => "the text is longer than max_length",
    }
}

refusal_error! {
    /// A text refused as a mailbox, or one whose length the parser's options refuse.
    ///
    /// A refusal holds nothing of the text. Both variants are `#[non_exhaustive]`:
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{MailboxParserError, MailboxReason};
    /// let _ = MailboxParserError::Syntax { reason: MailboxReason::MissingAt, index: None };
    /// ```
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{MailboxConstraint, MailboxParserError};
    /// let _ = MailboxParserError::Constraint { constraint: MailboxConstraint::MaxLength };
    /// ```
    ///
    /// ```
    /// use ltr8_internet::{MailboxParserError, MailboxReason};
    /// fn f(error: MailboxParserError) -> Option<(MailboxReason, Option<usize>)> {
    ///     match error {
    ///         MailboxParserError::Syntax { reason, index, .. } => Some((reason, index)),
    ///         _ => None,
    ///     }
    /// }
    /// ```
    MailboxParserError, MailboxReason, MailboxConstraint, Option<usize>,
    "The text is no mailbox.",
    "The text is of a length that the parser's options refuse."
}

type Fault = (MailboxReason, Option<usize>);

/// 1,024 code points, the longest text that a read admits where `allow_dot_atom_domain` is set and
/// no `max_length` is.
const MAX_LENGTH: usize = 1024;
/// 8,192 code points, the most that `max_length` may be: eight times the default.
const UPPER_BOUND: usize = 8 * MAX_LENGTH;
/// RFC 5321 section 4.5.3.1.1.
const LOCAL_PART_MAX: usize = 64;

fn is_atext(c: u32, internationalized: bool) -> bool {
    if c < 0x80 {
        return (c as u8).is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&(c as u8));
    }
    internationalized && !is_surrogate(c)
}

/// Judges the text as a mailbox and gives the place of its `@`.
fn scan(t: &[u8], dot_atom: bool, internationalized: bool) -> Result<usize, Fault> {
    let mut at: Option<usize> = None;
    let mut in_atom = false;
    for (i, c) in Chars::new(t) {
        if is_atext(c, internationalized) {
            in_atom = true;
        } else if c == u32::from(b'.') {
            if !in_atom {
                return Err((MailboxReason::EmptyAtom, Some(i)));
            }
            in_atom = false;
        } else if c == u32::from(b'@') {
            if at.is_some() {
                return Err((MailboxReason::SecondAt, Some(i)));
            }
            if i == 0 {
                return Err((MailboxReason::EmptyLocalPart, Some(0)));
            }
            if !in_atom {
                return Err((MailboxReason::EmptyAtom, Some(i)));
            }
            at = Some(i);
            in_atom = false;
            if !dot_atom {
                break;
            }
        } else {
            return Err((MailboxReason::Character, Some(i)));
        }
    }
    let Some(at) = at else {
        return Err((MailboxReason::MissingAt, Some(t.len())));
    };
    if !dot_atom && at > LOCAL_PART_MAX {
        return Err((MailboxReason::LocalPartTooLong, None));
    }
    if at + 1 == t.len() {
        return Err((MailboxReason::EmptyDomain, Some(t.len())));
    }
    if dot_atom {
        if !in_atom {
            return Err((MailboxReason::EmptyAtom, Some(t.len())));
        }
        return Ok(at);
    }
    let domain = &t[at + 1..];
    if let Some(second) = domain.iter().position(|&c| c == b'@') {
        return Err((MailboxReason::SecondAt, Some(at + 1 + second)));
    }
    if !internationalized {
        if let Some(beyond) = domain.iter().position(|&c| c >= 0x80) {
            return Err((MailboxReason::Character, Some(at + 1 + beyond)));
        }
    }
    host_name::scan(domain, &mut Forms::new()).map_err(|(reason, index)| {
        if reason == host_name::HostNameReason::NameTooLong {
            (MailboxReason::DomainTooLong, None)
        } else {
            (MailboxReason::Domain, index.map(|index| at + 1 + index))
        }
    })?;
    Ok(at)
}

/// A mailbox: the text either side of its first `@`, as written.
///
/// ```
/// use ltr8_internet::Mailbox;
///
/// let mailbox = Mailbox::parse("first.last@example.com")?;
/// assert_eq!(mailbox.local_part(), "first.last");
/// assert_eq!(mailbox.domain(), "example.com");
/// # Ok::<(), ltr8_internet::MailboxParserError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Mailbox {
    text: Box<str>,
    at: usize,
}

impl Mailbox {
    /// Reads a mailbox with no option: a local part of `dot-atom-text` of at most 64 octets, an
    /// `@`, and a host name of ASCII.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes.
    ///
    /// # Errors
    ///
    /// The text is no mailbox, with the [`MailboxReason`] and its index.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, MailboxParserError> {
        MailboxParser::ANY.parse(text)
    }

    /// Whether the text is a mailbox that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
        MailboxParser::ANY.is_valid(text)
    }

    /// The text before the first `@`, as written.
    #[must_use]
    pub fn local_part(&self) -> &str {
        &self.text[..self.at]
    }

    /// The text after the first `@`, as written.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.text[self.at + 1..]
    }
}

impl fmt::Display for Mailbox {
    /// The text as written, padded as a `String` is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.text)
    }
}

impl FromStr for Mailbox {
    type Err = MailboxParserError;

    fn from_str(text: &str) -> Result<Self, MailboxParserError> {
        Self::parse(text)
    }
}

/// A reader of mailboxes whose options decide what is admitted.
///
/// | Option | Admits |
/// |---|---|
/// | `allow_dot_atom_domain` | where `true`, a domain of any `dot-atom-text`, and neither side's own limit |
/// | `allow_internationalized` | where `true`, RFC 6531's mailbox: any character beyond ASCII but a surrogate in an `atext`, and U-labels in a host name domain |
/// | `min_length` | with `allow_dot_atom_domain`, a text of at least this many code points |
/// | `max_length` | with `allow_dot_atom_domain`, a text of at most this many code points, 1 to 8,192, 1,024 where it is not set |
///
/// The length is judged first, before the text is parsed, and a text of a length the options
/// refuse is refused for that, whatever else is wrong with it. The two lengths have no meaning
/// without `allow_dot_atom_domain`, where the standards bound the local part and the domain, and
/// options that give one without it make no parser. Options make no parser either where
/// `max_length` is 0 or above 8,192, or `min_length` is above `max_length`, set or by default.
///
/// Two parsers made of the same options, once resolved, are equal, and equal parsers answer every
/// text alike: an option given at its default is held as one left out.
///
/// ```
/// use ltr8_internet::{MailboxConstraint, MailboxParser, MailboxParserError};
///
/// static ANYWHERE: MailboxParser = match MailboxParser::builder()
///     .allow_dot_atom_domain(true)
///     .max_length(2048)
///     .build()
/// {
///     Ok(parser) => parser,
///     Err(_) => panic!("options that admit something"),
/// };
///
/// assert!(ANYWHERE.is_valid("user@localhost"));
/// assert!(matches!(
///     ANYWHERE.parse(&["a@", &"b".repeat(2048)].concat()),
///     Err(MailboxParserError::Constraint { constraint: MailboxConstraint::MaxLength, .. }),
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MailboxParser {
    min_length: Option<usize>,
    max_length: Option<usize>,
    allow_dot_atom_domain: Option<bool>,
    allow_internationalized: Option<bool>,
}

/// The options of a [`MailboxParser`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct MailboxParserBuilder {
    parser: MailboxParser,
}

impl MailboxParser {
    /// The parser with no option set: it is what [`Mailbox::parse`] reads with.
    pub const ANY: Self = Self {
        min_length: None,
        max_length: None,
        allow_dot_atom_domain: None,
        allow_internationalized: None,
    };

    /// Begins a parser whose options are set one at a time.
    pub const fn builder() -> MailboxParserBuilder {
        MailboxParserBuilder { parser: Self::ANY }
    }

    /// Reads the text to a mailbox.
    ///
    /// # Errors
    ///
    /// The text is of a length that the options refuse, or no mailbox.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<Mailbox, MailboxParserError> {
        let t = text.as_ref();
        let at = self.read(t)?;
        // A text that is read is UTF-8: an octet of no character is refused as a character.
        let text: Box<str> = core::str::from_utf8(t).map_or_else(|_| Box::from(""), Box::from);
        Ok(Mailbox { text, at })
    }

    /// Whether the text is one that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.read(text.as_ref()).is_ok()
    }

    fn read(&self, t: &[u8]) -> Result<usize, MailboxParserError> {
        if let Some(constraint) = self.length_violation(t) {
            let bound = match constraint {
                MailboxConstraint::MinLength => self.min_length,
                _ => Some(self.max_length.unwrap_or(MAX_LENGTH)),
            };
            return Err(MailboxParserError::Constraint { constraint, bound });
        }
        scan(
            t,
            self.allow_dot_atom_domain == Some(true),
            self.allow_internationalized == Some(true),
        )
        .map_err(|(reason, index)| MailboxParserError::Syntax { reason, index })
    }

    /// The option that a length breaks, `min_length` first, in code points. A text of `n` octets is
    /// of `n / 4` to `n` code points, so the length settles most texts and the rest is read no
    /// further than the limit. Where `allow_dot_atom_domain` is not set no length is judged.
    fn length_violation(&self, text: &[u8]) -> Option<MailboxConstraint> {
        if self.allow_dot_atom_domain != Some(true) {
            return None;
        }
        if self
            .min_length
            .is_some_and(|least| is_shorter_than_code_points_bytes(text, least))
        {
            Some(MailboxConstraint::MinLength)
        } else if is_longer_than_code_points_bytes(text, self.max_length.unwrap_or(MAX_LENGTH)) {
            Some(MailboxConstraint::MaxLength)
        } else {
            None
        }
    }
}

impl MailboxParserBuilder {
    /// Where `true`, admits a domain of any `dot-atom-text`, and no limit of the local part's or
    /// the domain's own, but the length of the text.
    pub const fn allow_dot_atom_domain(mut self, allow: bool) -> Self {
        self.parser.allow_dot_atom_domain = Some(allow);
        self
    }

    /// Where `true`, admits RFC 6531's mailbox.
    pub const fn allow_internationalized(mut self, allow: bool) -> Self {
        self.parser.allow_internationalized = Some(allow);
        self
    }

    /// Admits a text of at least this many code points, with `allow_dot_atom_domain`.
    pub const fn min_length(mut self, code_points: usize) -> Self {
        self.parser.min_length = Some(code_points);
        self
    }

    /// Admits a text of at most this many code points, 1 to 8,192, with
    /// `allow_dot_atom_domain`.
    pub const fn max_length(mut self, code_points: usize) -> Self {
        self.parser.max_length = Some(code_points);
        self
    }

    /// Makes the parser.
    ///
    /// # Errors
    ///
    /// Options make no parser in the cases that [`MailboxParser`] lists. The error says which, and
    /// names the first it finds, in this order: a length without `allow_dot_atom_domain`,
    /// `max_length`, then the two together.
    pub const fn build(self) -> Result<MailboxParser, BuildError> {
        let parser = self.parser;
        let dot_atom = matches!(parser.allow_dot_atom_domain, Some(true));
        if !dot_atom && (parser.min_length.is_some() || parser.max_length.is_some()) {
            return Err(BuildError(
                "min_length and max_length are for a mailbox with allow_dot_atom_domain alone",
            ));
        }
        let max = match parser.max_length {
            Some(max) => max,
            None => MAX_LENGTH,
        };
        if max == 0 {
            return Err(BuildError("max_length is 0, which admits no text"));
        }
        if max > UPPER_BOUND {
            return Err(BuildError("max_length is above 8192, the most there is"));
        }
        if let Some(min) = parser.min_length {
            if min > max {
                return Err(BuildError("min_length is above max_length"));
            }
        }
        Ok(MailboxParser {
            min_length: match parser.min_length {
                Some(0) => None,
                other => other,
            },
            max_length: match parser.max_length {
                Some(MAX_LENGTH) => None,
                other => other,
            },
            allow_dot_atom_domain: if dot_atom { Some(true) } else { None },
            allow_internationalized: match parser.allow_internationalized {
                Some(true) => Some(true),
                _ => None,
            },
        })
    }
}
