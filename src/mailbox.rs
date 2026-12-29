//! A mailbox, `local-part "@" domain`: an SMTP mailbox by the owner's ruling. The local part is RFC
//! 5322 section 3.2.3's `dot-atom-text` of at most 64 octets (RFC 5321 section 4.5.3.1.1), and the
//! domain is a host name of ASCII, or with RFC 6531's option a host name beyond it. Quoted local
//! parts, comments, folding white space, obsolete forms and address literals are refused.

use alloc::boxed::Box;
use core::error::Error;
use core::fmt;
use core::str::FromStr;

use ltr8_unicode_units::{is_longer_than_code_points_bytes, is_shorter_than_code_points_bytes};

use crate::address::judged_str;
use crate::error::{BuildError, at, code_enum, count_of, length_message};
use crate::host_name::{self, Forms};
use crate::sink::Sink;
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

/// A text refused as a mailbox, or one whose length the format's options refuse: what every read
/// and write of a [`MailboxFormat`] answers when it refuses.
///
/// It holds nothing of the text, so it is safe to log: a reason and an index, or which length,
/// the text's count of code points and the bound. A text past `max_length` or short of
/// `min_length` is refused for its length, whatever else is wrong with it, and is told from a
/// malformed one by the variant. Both variants are `#[non_exhaustive]`, and a program cannot make
/// one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{MailboxParserError, MailboxReason};
/// let _ = MailboxParserError::Syntax { reason: MailboxReason::MissingAt, index: None };
/// ```
///
/// ```compile_fail,E0639
/// use ltr8_internet::{MailboxConstraint, MailboxParserError};
/// let _ = MailboxParserError::Length {
///     constraint: MailboxConstraint::MaxLength,
///     count: 2,
///     bound: 1,
/// };
/// ```
///
/// ```
/// use ltr8_internet::{MailboxParserError, MailboxReason};
/// fn f(error: MailboxParserError) -> Option<(MailboxReason, Option<usize>)> {
///     match error {
///         MailboxParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         MailboxParserError::Length { .. } => None,
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{MailboxParserError, MailboxReason};
/// fn f(error: MailboxParserError) -> Option<(MailboxReason, Option<usize>)> {
///     match error {
///         MailboxParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         MailboxParserError::Length { .. } => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MailboxParserError {
    /// The text is no mailbox.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: MailboxReason,
        /// Where, in bytes from the start of the text given. `LOCAL_PART_TOO_LONG` and
        /// `DOMAIN_TOO_LONG` have none.
        index: Option<usize>,
    },
    /// The text is of a length that `min_length` or `max_length` refuses, which is judged first.
    #[non_exhaustive]
    Length {
        /// Which bound: [`MailboxConstraint::MinLength`] or [`MailboxConstraint::MaxLength`].
        constraint: MailboxConstraint,
        /// The text's length in code points, each ill-formed subpart of UTF-8 one. It is counted
        /// only where this error is made: a quiet read and a check count no further than the
        /// bound.
        count: u64,
        /// The bound in force, in code points: the option's figure, and nothing of the text.
        bound: u64,
    },
}

impl fmt::Display for MailboxParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::Length { constraint, .. } => length_message(f, constraint.name()),
        }
    }
}

impl Error for MailboxParserError {}

type Fault = (MailboxReason, Option<usize>);

/// 1,024 code points, the longest text that a read admits where no `max_length` is set. Without
/// `allow_dot_atom_domain` the sides' own bounds keep every mailbox within 318.
const MAX_LENGTH: u64 = 1024;
/// 8,192 code points, the most that `max_length` may be: eight times the default.
const UPPER_BOUND: u64 = 8 * MAX_LENGTH;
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
/// use ltr8_internet::MailboxFormat;
///
/// let mailbox = MailboxFormat::STANDARD.read("first.last@example.com")?;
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

    /// [`MailboxFormat::STANDARD`]'s read.
    fn from_str(text: &str) -> Result<Self, MailboxParserError> {
        MailboxFormat::STANDARD.read(text)
    }
}

/// Why a text is refused, before the error is made: the error's count is made only for `read`.
enum Judged {
    Short,
    Long,
    Syntax(Fault),
}

/// Reads and writes a mailbox, under options that decide what is admitted: one value for both
/// directions.
///
/// | Option | Admits |
/// |---|---|
/// | `allow_dot_atom_domain` | where `true`, a domain of any `dot-atom-text`, and neither side's own limit |
/// | `allow_internationalized` | where `true`, RFC 6531's mailbox: any character beyond ASCII but a surrogate in an `atext`, and U-labels in a host name domain |
/// | `min_length` | with `allow_dot_atom_domain`, a text of at least this many code points |
/// | `max_length` | with `allow_dot_atom_domain`, a text of at most this many code points, 1 to 8,192, 1,024 where it is not set |
///
/// With no option it reads RFC 5321's mailbox: a local part of `dot-atom-text` of at most 64
/// octets, an `@`, and a host name of ASCII. The length is judged first, before the text is
/// parsed, and a text of a length the options refuse is refused for that, as
/// [`MailboxParserError::Length`], whatever else is wrong with it. The two lengths are judged only
/// with `allow_dot_atom_domain`: without it the standards bound the local part and the domain,
/// which keep every mailbox within 318 code points, and options that give a length without it make
/// no format. Options make no format either where `max_length` is 0 or above 8,192, or
/// `min_length` is above `max_length`, set or by default.
///
/// A mailbox is its text as written: the local part is case-sensitive, and the domain is not
/// folded. A write appends that text, where this format's read reads it, and refuses it, as the
/// read does, where it does not, as a mailbox read under wider options may be. Two formats made
/// of the same options, once resolved, are equal, and equal formats answer every text alike: an
/// option given at its default is held as one left out.
///
/// ```
/// use ltr8_internet::{MailboxConstraint, MailboxFormat, MailboxParserError};
///
/// static ANYWHERE: MailboxFormat = match MailboxFormat::builder()
///     .allow_dot_atom_domain(true)
///     .max_length(2048)
///     .build()
/// {
///     Ok(format) => format,
///     Err(_) => panic!("options that admit something"),
/// };
///
/// assert!(ANYWHERE.is_valid("user@localhost"));
/// assert!(matches!(
///     ANYWHERE.read(&["a@", &"b".repeat(2048)].concat()),
///     Err(MailboxParserError::Length { constraint: MailboxConstraint::MaxLength, .. }),
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MailboxFormat {
    min_length: u64,
    max_length: u64,
    allow_dot_atom_domain: bool,
    allow_internationalized: bool,
}

/// The options of a [`MailboxFormat`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct MailboxFormatBuilder {
    min_length: Option<u64>,
    max_length: Option<u64>,
    allow_dot_atom_domain: Option<bool>,
    allow_internationalized: Option<bool>,
}

impl MailboxFormat {
    /// The format with no option set: RFC 5321's mailbox, in ASCII.
    pub const STANDARD: Self = Self {
        min_length: 0,
        max_length: MAX_LENGTH,
        allow_dot_atom_domain: false,
        allow_internationalized: false,
    };

    /// Begins a format whose options are set one at a time.
    pub const fn builder() -> MailboxFormatBuilder {
        MailboxFormatBuilder {
            min_length: None,
            max_length: None,
            allow_dot_atom_domain: None,
            allow_internationalized: None,
        }
    }

    /// Whether a domain may be any `dot-atom-text`: `false` where `allow_dot_atom_domain` is not
    /// set.
    #[must_use]
    pub const fn allow_dot_atom_domain(&self) -> bool {
        self.allow_dot_atom_domain
    }

    /// Whether the text may hold characters beyond ASCII, RFC 6531's: `false` where
    /// `allow_internationalized` is not set.
    #[must_use]
    pub const fn allow_internationalized(&self) -> bool {
        self.allow_internationalized
    }

    /// The fewest code points a text may have: 0 where `min_length` is not set.
    #[must_use]
    pub const fn min_length(&self) -> u64 {
        self.min_length
    }

    /// The most code points a text may have, in force: 1,024 where `max_length` is not set, in
    /// every mode. Without `allow_dot_atom_domain` the sides' own bounds keep a mailbox within 318
    /// code points, so a longer text is refused for the side that is too long and never for its
    /// length.
    #[must_use]
    pub const fn max_length(&self) -> u64 {
        self.max_length
    }

    /// Judges the text: its length in code points first, `min_length` first, then the grammar. A
    /// text of `n` octets is of `n / 4` to `n` code points, so the length settles most texts and
    /// the rest is read no further than the bound. Where `allow_dot_atom_domain` is not set no
    /// length is judged.
    fn judge(&self, t: &[u8]) -> Result<usize, Judged> {
        if self.allow_dot_atom_domain {
            if is_shorter_than_code_points_bytes(t, figure(self.min_length)) {
                return Err(Judged::Short);
            }
            if is_longer_than_code_points_bytes(t, figure(self.max_length)) {
                return Err(Judged::Long);
            }
        }
        scan(t, self.allow_dot_atom_domain, self.allow_internationalized).map_err(Judged::Syntax)
    }

    /// The error of a text refused, its count made here and only here.
    fn error(&self, t: &[u8], judged: Judged) -> MailboxParserError {
        match judged {
            Judged::Short => MailboxParserError::Length {
                constraint: MailboxConstraint::MinLength,
                count: count_of(t),
                bound: self.min_length,
            },
            Judged::Long => MailboxParserError::Length {
                constraint: MailboxConstraint::MaxLength,
                count: count_of(t),
                bound: self.max_length,
            },
            Judged::Syntax((reason, index)) => MailboxParserError::Syntax { reason, index },
        }
    }

    fn checked(&self, t: &[u8]) -> Result<usize, MailboxParserError> {
        self.judge(t).map_err(|judged| self.error(t, judged))
    }

    /// Reads the text to a mailbox.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes from the start of the text given, a slice of a larger one among them.
    ///
    /// # Errors
    ///
    /// The text is of a length that the options refuse, or no mailbox, with the [`MailboxReason`]
    /// and its index.
    pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<Mailbox, MailboxParserError> {
        let t = text.as_ref();
        let at = self.checked(t)?;
        Ok(Mailbox {
            text: Box::from(judged_str(t)),
            at,
        })
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error, and
    /// counts no further than a bound.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<Mailbox> {
        let t = text.as_ref();
        let at = self.judge(t).ok()?;
        Some(Mailbox {
            text: Box::from(judged_str(t)),
            at,
        })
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
    ) -> Result<&'t str, MailboxParserError> {
        let t = text.as_ref();
        self.checked(t)?;
        Ok(judged_str(t))
    }

    /// What [`read_str`](Self::read_str) answers, or `None` where it refuses.
    #[must_use]
    pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
        let t = text.as_ref();
        self.judge(t).ok()?;
        Some(judged_str(t))
    }

    /// Reads the text and answers what the caller's function makes of the text as given and the
    /// place of its `@`, in bytes. The function is called once, after the text is judged by every
    /// option, and never for a text refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, usize) -> V,
    ) -> Result<V, MailboxParserError> {
        let t = text.as_ref();
        let at = self.checked(t)?;
        Ok(value(judged_str(t), at))
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls the
    /// function only for a text it reads.
    pub fn try_read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, usize) -> V,
    ) -> Option<V> {
        let t = text.as_ref();
        let at = self.judge(t).ok()?;
        Some(value(judged_str(t), at))
    }

    /// Whether [`read`](Self::read) reads the text. It makes no error and allocates nothing, but
    /// for a label of a run of more than four combining marks that the quick check of NFC leaves
    /// open: that check is ltr8-unicode-identifier's, which allocates for such a run.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.judge(text.as_ref()).is_ok()
    }

    /// Appends the mailbox's text, which the format's [`read`](Self::read) gives back as an equal
    /// mailbox, where the read reads it.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the mailbox's text, which a mailbox read under wider
    /// options may give. Nothing is appended.
    pub fn write<S: Sink>(
        &self,
        sink: &mut S,
        mailbox: &Mailbox,
    ) -> Result<(), MailboxParserError> {
        self.write_str(sink, &mailbox.text)
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged under every option. A mailbox's parts are its text.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text. Nothing is appended.
    pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), MailboxParserError> {
        self.checked(text.as_bytes())?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the mailbox. It spells nothing.
    #[must_use]
    pub fn is_writable(&self, mailbox: &Mailbox) -> bool {
        self.is_valid(&*mailbox.text)
    }

    /// Whether [`write_str`](Self::write_str) writes the text, which is where
    /// [`is_valid`](Self::is_valid) is true.
    #[must_use]
    pub fn is_writable_str(&self, text: &str) -> bool {
        self.is_valid(text)
    }
}

/// A figure of the options as a count of code points to judge by: every figure is at most 65,536.
fn figure(bound: u64) -> usize {
    usize::try_from(bound).unwrap_or(usize::MAX)
}

impl Default for MailboxFormat {
    /// [`MailboxFormat::STANDARD`].
    fn default() -> Self {
        Self::STANDARD
    }
}

impl MailboxFormatBuilder {
    /// Where `true`, admits a domain of any `dot-atom-text`, and no limit of the local part's or
    /// the domain's own, but the length of the text.
    pub const fn allow_dot_atom_domain(mut self, allow: bool) -> Self {
        self.allow_dot_atom_domain = Some(allow);
        self
    }

    /// Where `true`, admits RFC 6531's mailbox.
    pub const fn allow_internationalized(mut self, allow: bool) -> Self {
        self.allow_internationalized = Some(allow);
        self
    }

    /// Admits a text of at least this many code points, with `allow_dot_atom_domain`.
    pub const fn min_length(mut self, code_points: u64) -> Self {
        self.min_length = Some(code_points);
        self
    }

    /// Admits a text of at most this many code points, 1 to 8,192, with
    /// `allow_dot_atom_domain`.
    pub const fn max_length(mut self, code_points: u64) -> Self {
        self.max_length = Some(code_points);
        self
    }

    /// Makes the format.
    ///
    /// # Errors
    ///
    /// Options make no format in the cases that [`MailboxFormat`] lists. The error says which, and
    /// names the first it finds, in this order: a length without `allow_dot_atom_domain`,
    /// `max_length`, then the two together.
    pub const fn build(self) -> Result<MailboxFormat, BuildError> {
        let dot_atom = matches!(self.allow_dot_atom_domain, Some(true));
        if !dot_atom && (self.min_length.is_some() || self.max_length.is_some()) {
            return Err(BuildError(
                "min_length and max_length are for a mailbox with allow_dot_atom_domain alone",
            ));
        }
        let max = match self.max_length {
            Some(max) => max,
            None => MAX_LENGTH,
        };
        if max == 0 {
            return Err(BuildError("max_length is 0, which admits no text"));
        }
        if max > UPPER_BOUND {
            return Err(BuildError("max_length is above 8192, the most there is"));
        }
        let min = match self.min_length {
            Some(min) => min,
            None => 0,
        };
        if min > max {
            return Err(BuildError("min_length is above max_length"));
        }
        Ok(MailboxFormat {
            min_length: min,
            max_length: max,
            allow_dot_atom_domain: dot_atom,
            allow_internationalized: matches!(self.allow_internationalized, Some(true)),
        })
    }
}
