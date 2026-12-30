//! Host names by IDNA2008 (RFC 5890 to 5893) over RFC 1123 section 2.1's labels, with nothing
//! mapped: UTS #46 is not applied. A name is read once, label by label, and kept as its two forms.

use alloc::boxed::Box;
use core::error::Error;
use core::fmt;
use core::str::FromStr;

use crate::address::judged_str;
use crate::error::{BuildError, at, code_enum};
use crate::idna::{
    Layout, breaks_bidi_rule, character_violation, has_right_to_left, is_decimal_number,
    layout_problem,
};
use crate::punycode::{self, Label};
use crate::sink::Sink;
use crate::text::{decode, to_char};

code_enum! {
    /// Why a text is refused as a host name. The whole text is judged first, then each label from
    /// the left, then the name.
    HostNameReason, code, "reason" {
        /// The text is empty. The index is 0.
        Empty = "EMPTY" => "the name is empty",
        /// A `%`. The index is the first.
        PercentEncoded = "PERCENT_ENCODED" => "a percent sign",
        /// The text ends in `.`. The index is that `.`.
        TrailingDot = "TRAILING_DOT" => "a trailing dot",
        /// Two dots together, or a leading one. The index is the empty label's place.
        EmptyLabel = "EMPTY_LABEL" => "an empty label",
        /// Under `refuse_idn`, a label that begins `xn--` in any case, or holds a character beyond
        /// ASCII, a lone surrogate and an octet of no character among them. It is judged first of
        /// a label's checks, but for its size where that alone tells. The index is the label's
        /// start.
        InternationalizedLabel = "INTERNATIONALIZED_LABEL"
            => "an internationalized label, which the refuse_idn option refuses",
        /// A label beginning `xn--` whose rest is no Punycode, decodes to ASCII alone, or does not
        /// encode back to itself. The index is the label's start.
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
        /// A label of more than 63 octets as an A-label, judged first of a label's reasons where
        /// its size alone tells. The index is the label's start.
        LabelTooLong = "LABEL_TOO_LONG" => "a label of more than 63 octets as an A-label",
        /// The last label, as a U-label, begins with a decimal digit. The index is the last
        /// label's start.
        LastLabelDigit = "LAST_LABEL_DIGIT" => "a last label that begins with a digit",
        /// A name that holds right-to-left text and a label that breaks RFC 5893's rule. The index
        /// is the first such label's start.
        BidiRule = "BIDI_RULE" => "a label that breaks the Bidi rule",
        /// A name of more than 253 octets as A-labels. It has no index.
        NameTooLong = "NAME_TOO_LONG" => "a name of more than 253 octets as A-labels",
    }
}

/// A text refused as a host name, or a name that a format's `refuse_idn` refuses: what every read
/// and write of a [`HostNameFormat`] answers when it refuses.
///
/// A refusal holds nothing of the text, so it is safe to log. The variant is `#[non_exhaustive]`,
/// so that a member can be added to it and another variant to the enum, and a program cannot make
/// one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{HostNameParserError, HostNameReason};
/// let _ = HostNameParserError::Syntax { reason: HostNameReason::Empty, index: None };
/// ```
///
/// ```
/// use ltr8_internet::{HostNameParserError, HostNameReason};
/// fn f(error: HostNameParserError) -> Option<(HostNameReason, Option<usize>)> {
///     match error {
///         HostNameParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{HostNameParserError, HostNameReason};
/// fn f(error: HostNameParserError) -> (HostNameReason, Option<usize>) {
///     match error {
///         HostNameParserError::Syntax { reason, index, .. } => (reason, index),
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostNameParserError {
    /// The text is no host name, or one that `refuse_idn` refuses, or a write's name is one that
    /// it refuses.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: HostNameReason,
        /// Where, in bytes from the start of the text given. `NAME_TOO_LONG` has none. A write of
        /// a name is refused as the read of the text it would have appended, its U-labels, and the
        /// index is into that text.
        index: Option<usize>,
    },
}

impl fmt::Display for HostNameParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
        }
    }
}

impl Error for HostNameParserError {}

pub(crate) type Fault = (HostNameReason, Option<usize>);

/// The most octets of a name as A-labels, RFC 1035 section 2.3.4.
const NAME_MAX: usize = 253;
/// The most octets of a label as an A-label.
const LABEL_MAX: usize = 63;
/// A name of at most `NAME_MAX` octets as A-labels is at most four times that as U-labels: every
/// character of a U-label is an octet or more of its A-label.
const UNICODE_MAX: usize = 4 * NAME_MAX;

/// The two forms of a name, built on the stack as its labels are read, so that a name that is
/// kept is made in one allocation and one that is only asked about in none, of a name whose
/// labels NFC's quick check settles, as [`HostNameFormat`] says under Allocation.
pub(crate) struct Forms {
    ascii: [u8; NAME_MAX],
    unicode: [u8; UNICODE_MAX],
    ascii_length: usize,
    unicode_length: usize,
    pub(crate) internationalized: bool,
}

impl Forms {
    pub(crate) const fn new() -> Self {
        Self {
            ascii: [0; NAME_MAX],
            unicode: [0; UNICODE_MAX],
            ascii_length: 0,
            unicode_length: 0,
            internationalized: false,
        }
    }

    /// Counts the octets of an A-label, and keeps them while the name is short enough to be one.
    fn add_ascii(&mut self, bytes: &[u8]) {
        if self.ascii_length + bytes.len() <= NAME_MAX {
            self.ascii[self.ascii_length..self.ascii_length + bytes.len()].copy_from_slice(bytes);
        }
        self.ascii_length += bytes.len();
    }

    fn add_unicode(&mut self, character: u32) {
        let mut buffer = [0u8; 4];
        let bytes = to_char(character).map_or(&b""[..], |c| c.encode_utf8(&mut buffer).as_bytes());
        if self.unicode_length + bytes.len() <= UNICODE_MAX {
            self.unicode[self.unicode_length..self.unicode_length + bytes.len()]
                .copy_from_slice(bytes);
        }
        self.unicode_length += bytes.len();
    }

    pub(crate) fn ascii(&self) -> &[u8] {
        &self.ascii[..self.ascii_length]
    }

    pub(crate) fn unicode(&self) -> &[u8] {
        &self.unicode[..self.unicode_length]
    }
}

/// One label: its characters folded to lower case, and the byte each starts at.
struct Characters {
    label: Label<64>,
    offsets: [u8; 64],
    non_ascii: bool,
}

/// Reads a label's characters from `start` to the next `.`, or to the end, or until they are more
/// than a label may hold, which is `None`.
fn characters(t: &[u8], start: usize) -> (Option<Characters>, usize) {
    let mut found = Characters {
        label: Label::new(),
        offsets: [0; 64],
        non_ascii: false,
    };
    let mut at = start;
    while at < t.len() && t[at] != b'.' {
        let (c, size) = decode(t, at);
        if found.label.length > LABEL_MAX - 1 {
            return (None, at);
        }
        let c = if (0x41..=0x5A).contains(&c) {
            c + 32
        } else {
            c
        };
        found.offsets[found.label.length] = (at - start) as u8;
        found.non_ascii |= c >= 0x80;
        found.label.push(c);
        at += size;
    }
    // A label of a character beyond ASCII is of 59 at most: `xn--` and an octet a character.
    if found.non_ascii && found.label.length > LABEL_MAX - 4 {
        return (None, at);
    }
    (Some(found), at)
}

fn layout_fault(problem: &Layout) -> (HostNameReason, usize) {
    match problem {
        Layout::NotNfc => (HostNameReason::NotNfc, 0),
        Layout::ReservedHyphens(at) => (HostNameReason::ReservedHyphens, *at),
        Layout::LabelHyphen(at) => (HostNameReason::LabelHyphen, *at),
        Layout::LeadingMark => (HostNameReason::LeadingCombiningMark, 0),
    }
}

/// RFC 5891 section 5.4's checks over a folded U-label: the reason, and a place in characters.
fn u_label_problem(label: &[u32]) -> Option<(HostNameReason, usize)> {
    if let Some(problem) = layout_problem(label) {
        return Some(layout_fault(&problem));
    }
    character_violation(label).map(|at| (HostNameReason::CharacterNotPermitted, at))
}

/// RFC 1123's letters, digits and hyphens: the first fault of a label of ASCII that is no A-label.
fn ldh_problem(label: &[u32]) -> Option<(HostNameReason, usize)> {
    for (at, &c) in label.iter().enumerate() {
        if !matches!(c, 0x61..=0x7A | 0x30..=0x39 | 0x2D) {
            return Some((HostNameReason::LabelCharacter, at));
        }
    }
    if label[0] == 0x2D {
        return Some((HostNameReason::LabelHyphen, 0));
    }
    if label[label.len() - 1] == 0x2D {
        return Some((HostNameReason::LabelHyphen, label.len() - 1));
    }
    if label.len() >= 4 && label[2] == 0x2D && label[3] == 0x2D {
        return Some((HostNameReason::ReservedHyphens, 2));
    }
    None
}

/// Judges the text as a host name, and writes its two forms. A name is judged by the whole text
/// first, then label by label, then as a name. Under `refuse_idn` an internationalized label is
/// refused before IDNA's rules judge it, and the labels after it are not read.
pub(crate) fn scan(t: &[u8], forms: &mut Forms, refuse_idn: bool) -> Result<(), Fault> {
    use HostNameReason::{
        BidiRule, EmptyLabel, InternationalizedLabel, LabelTooLong, LastLabelDigit, NameTooLong,
        NotAnALabel,
    };
    if t.is_empty() {
        return Err((HostNameReason::Empty, Some(0)));
    }
    if let Some(at) = t.iter().position(|&c| c == b'%') {
        return Err((HostNameReason::PercentEncoded, Some(at)));
    }
    if t[t.len() - 1] == b'.' {
        return Err((HostNameReason::TrailingDot, Some(t.len() - 1)));
    }
    let mut start = 0;
    let (mut last_start, mut last_first);
    let mut some_right_to_left = false;
    let mut first_breaking: Option<usize> = None;
    loop {
        if t[start] == b'.' {
            return Err((EmptyLabel, Some(start)));
        }
        let (found, end) = characters(t, start);
        let Some(found) = found else {
            return Err((LabelTooLong, Some(start)));
        };
        let chars = found.label.as_slice();
        // The characters are folded, so `XN--` is met as `xn--`; `--` in the third and fourth
        // places of another label of ASCII is no A-label, and is left to RESERVED_HYPHENS.
        if refuse_idn && (found.non_ascii || chars.starts_with(&[0x78, 0x6E, 0x2D, 0x2D])) {
            return Err((InternationalizedLabel, Some(start)));
        }
        if start > 0 {
            forms.add_ascii(b".");
            forms.add_unicode(u32::from(b'.'));
        }
        let (breaks, right_to_left);
        if !found.non_ascii {
            let mut ascii = [0u8; 64];
            for (at, &c) in chars.iter().enumerate() {
                ascii[at] = c as u8;
            }
            let ascii = &ascii[..chars.len()];
            if ascii.starts_with(b"xn--") {
                let rest = &ascii[4..];
                let mut decoded = Label::<64>::new();
                let read = punycode::decode(rest, &mut decoded);
                let u_label = decoded.as_slice();
                if read.is_err() || u_label.iter().all(|&c| c < 0x80) {
                    return Err((NotAnALabel, Some(start)));
                }
                if let Some((reason, _)) = u_label_problem(u_label) {
                    return Err((reason, Some(start)));
                }
                // The A-label is held to the encoding of the label it decodes to. No text can fail
                // this and read: a Punycode text has one decoding per label and one encoding per
                // decoding, which a search of every text of up to 4 characters and 22 million
                // random ones of up to 25 found true. The check stays as a defence against a
                // change of the decoder.
                let mut again = [0u8; 64];
                if punycode::encode(u_label, &mut again) != Some(rest.len())
                    || &again[..rest.len()] != rest
                {
                    return Err((NotAnALabel, Some(start)));
                }
                forms.internationalized = true;
                forms.add_ascii(ascii);
                for &c in u_label {
                    forms.add_unicode(c);
                }
                right_to_left = has_right_to_left(u_label);
                breaks = breaks_bidi_rule(u_label);
                last_first = u_label[0];
            } else {
                if let Some((reason, at)) = ldh_problem(chars) {
                    return Err((reason, Some(start + at)));
                }
                forms.add_ascii(ascii);
                for &c in chars {
                    forms.add_unicode(c);
                }
                // Such a label has the classes L, EN and ES alone, so the rule fails where its
                // first character is a digit.
                breaks = chars[0] <= u32::from(b'9');
                right_to_left = false;
                last_first = chars[0];
            }
        } else {
            if let Some((reason, at)) = u_label_problem(chars) {
                return Err((reason, Some(start + usize::from(found.offsets[at]))));
            }
            let mut digits = [0u8; 64];
            let Some(length) = punycode::encode(chars, &mut digits[..LABEL_MAX - 4]) else {
                return Err((LabelTooLong, Some(start)));
            };
            forms.internationalized = true;
            forms.add_ascii(b"xn--");
            forms.add_ascii(&digits[..length]);
            for &c in chars {
                forms.add_unicode(c);
            }
            right_to_left = has_right_to_left(chars);
            breaks = breaks_bidi_rule(chars);
            last_first = chars[0];
        }
        some_right_to_left |= right_to_left;
        if breaks && first_breaking.is_none() {
            first_breaking = Some(start);
        }
        last_start = start;
        if end == t.len() {
            break;
        }
        start = end + 1;
    }
    if is_decimal_number(last_first) {
        return Err((LastLabelDigit, Some(last_start)));
    }
    if forms.internationalized && some_right_to_left {
        if let Some(at) = first_breaking {
            return Err((BidiRule, Some(at)));
        }
    }
    if forms.ascii_length > NAME_MAX {
        return Err((NameTooLong, None));
    }
    Ok(())
}

/// A host name: its A-label form and its U-label form, both in lower case. Two names are equal when
/// their A-label forms are, and the U-label form follows from it.
///
/// A name is kept in one allocation of the size of its two forms, which is one form where the name
/// has no label beyond ASCII.
///
/// ```
/// use ltr8_internet::HostNameFormat;
///
/// let name = HostNameFormat::STANDARD.read("Stra\u{df}e.Example")?;
/// assert_eq!(name.ascii(), "xn--strae-oqa.example");
/// assert_eq!(name.unicode(), "stra\u{df}e.example");
/// assert_eq!(name.to_string(), "stra\u{df}e.example");
/// # Ok::<(), ltr8_internet::HostNameParserError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostName {
    /// The A-label form, then the U-label form where the name has a label beyond ASCII.
    text: Box<str>,
    ascii_length: usize,
}

impl HostName {
    pub(crate) fn from_forms(forms: &Forms) -> Self {
        let ascii = forms.ascii();
        let mut text = alloc::string::String::with_capacity(
            ascii.len()
                + if forms.internationalized {
                    forms.unicode().len()
                } else {
                    0
                },
        );
        // The forms are written from characters and ASCII, so both are UTF-8.
        text.push_str(core::str::from_utf8(ascii).unwrap_or(""));
        if forms.internationalized {
            text.push_str(core::str::from_utf8(forms.unicode()).unwrap_or(""));
        }
        Self {
            ascii_length: ascii.len(),
            text: text.into_boxed_str(),
        }
    }

    /// The name with each internationalized label as its A-label, in lower case.
    #[must_use]
    pub fn ascii(&self) -> &str {
        &self.text[..self.ascii_length]
    }

    /// The name with each internationalized label as its U-label, in lower case: what `Display`
    /// writes.
    #[must_use]
    pub fn unicode(&self) -> &str {
        if self.text.len() == self.ascii_length {
            &self.text
        } else {
            &self.text[self.ascii_length..]
        }
    }

    /// Whether the name holds an A-label or a U-label.
    #[must_use]
    pub fn is_internationalized(&self) -> bool {
        self.text.len() != self.ascii_length
    }
}

impl fmt::Display for HostName {
    /// The U-label form, padded as a `String` is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.unicode())
    }
}

impl FromStr for HostName {
    type Err = HostNameParserError;

    /// [`HostNameFormat::STANDARD`]'s read.
    fn from_str(text: &str) -> Result<Self, HostNameParserError> {
        HostNameFormat::STANDARD.read(text)
    }
}

/// Reads and writes a host name, under one option that decides whether a name beyond ASCII is
/// read: one value for both directions.
///
/// | Option | Refuses |
/// |---|---|
/// | `refuse_idn` | where `true`, a name with an A-label or a U-label |
///
/// The option narrows what the grammar reads, and breaks no constraint: a label it refuses is
/// refused as [`HostNameReason::InternationalizedLabel`] at the label's start, in its place among
/// the labels, from the left, first of the label's checks but for its size where that alone tells,
/// and before IDNA's rules judge it. A label is internationalized where it begins `xn--`, in any
/// case, or holds a character beyond ASCII, an octet of no character among them; `--` in the third
/// and fourth places of another label of ASCII is `RESERVED_HYPHENS`, as without the option. A
/// format with the option given as `false`, its default, is equal to one with none, and equal
/// formats answer every text alike. A name is bounded by its standards, 63 octets a label and 253
/// a name, and has no length option.
///
/// A write spells a name as its U-label form, [`HostName::unicode`], in lower case, as `Display`
/// does: the one spelling of the name, which the read gives back as an equal name. Its A-label
/// form, [`HostName::ascii`], is written as a text, by [`write_str`](Self::write_str), which
/// appends a text as given where the read reads it.
///
/// # Allocation
///
/// A check, a quiet read and a refusal take nothing from the heap, and a read takes only the name
/// it keeps, for a name each of whose labels NFC's quick check settles, as Yes or as No: every
/// label of ASCII that is no A-label, every label none of whose characters the quick check leaves
/// open, and an A-label whose Punycode decodes to such a label. The calls are each read, quiet
/// read, check and write of a text of this format, of [`HostFormat`](crate::HostFormat) and of
/// [`HostPortFormat`](crate::HostPortFormat), their `write_parts` and `is_writable_parts`, and
/// those of a [`MailboxFormat`](crate::MailboxFormat) whose domain is internationalized.
///
/// A label that the quick check leaves open, Maybe, may take the heap in those calls. The NFC check
/// of the released ltr8-unicode-identifier, which this library calls, keeps four characters on the
/// stack, and takes the heap where the decomposition it holds needs more. U+1F82, U+1F82 and U+1161
/// take it, and U+1F82 and U+1161 do not; `q`, U+0301 and U+1F82 take it, and `q`, U+0301 and
/// U+1F80 do not; U+00E9, three U+0301 and `a` take it, and U+00E9, two U+0301 and `a` do not; `x`,
/// four U+0301 and `y` take it, and `x`, three U+0301 and `y` do not; U+1E17, two U+0301 and `y`
/// take it, and U+1E17, one U+0301 and `y` do not. The exact condition is that crate's, and is not
/// promised. It goes when that crate's check stops taking the heap.
///
/// ```
/// use ltr8_internet::{HostNameFormat, HostNameParserError, HostNameReason};
///
/// static ASCII_ONLY: HostNameFormat = match HostNameFormat::builder().refuse_idn(true).build() {
///     Ok(format) => format,
///     Err(_) => panic!("options that admit something"),
/// };
///
/// assert!(ASCII_ONLY.is_valid("example.com"));
/// assert!(matches!(
///     ASCII_ONLY.read("www.xn--strae-oqa.example"),
///     Err(HostNameParserError::Syntax {
///         reason: HostNameReason::InternationalizedLabel,
///         index: Some(4),
///         ..
///     }),
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostNameFormat {
    refuse_idn: bool,
}

/// The options of a [`HostNameFormat`]. A setter that is called twice keeps the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct HostNameFormatBuilder {
    refuse_idn: bool,
}

impl HostNameFormat {
    /// The format with no option set: any host name, IDNA2008's.
    pub const STANDARD: Self = Self { refuse_idn: false };

    /// Begins a format whose options are set one at a time.
    pub const fn builder() -> HostNameFormatBuilder {
        HostNameFormatBuilder { refuse_idn: false }
    }

    /// Whether a name with an A-label or a U-label is refused: `false` where `refuse_idn` is not
    /// set.
    #[must_use]
    pub const fn refuse_idn(&self) -> bool {
        self.refuse_idn
    }

    /// Judges the text, writing the name's two forms into `forms`. The refusal is a [`Fault`] so
    /// that a quiet read and a check make no error.
    fn judge(&self, t: &[u8], forms: &mut Forms) -> Result<(), Fault> {
        scan(t, forms, self.refuse_idn)
    }

    /// The read's error of a text refused.
    fn error((reason, index): Fault) -> HostNameParserError {
        HostNameParserError::Syntax { reason, index }
    }

    /// Whether the options refuse a write of a name: a name written is its U-labels, whatever
    /// spelling it was read from, so `refuse_idn` refuses one that is internationalized.
    const fn held(&self, internationalized: bool) -> bool {
        internationalized && self.refuse_idn
    }

    /// The refusal of a write of a name that [`held`](Self::held) refuses: the read's refusal of
    /// the text the write would have appended, its U-labels, with the read's index into that text.
    fn refused(&self, name: &HostName) -> HostNameParserError {
        let text = name.unicode();
        match self.judge(text.as_bytes(), &mut Forms::new()) {
            Err(fault) => Self::error(fault),
            // No name that `held` refuses reads under the same options; the reason is kept so.
            Ok(()) => Self::error((HostNameReason::InternationalizedLabel, None)),
        }
    }

    /// Reads the text to a host name.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes from the start of the text given, a slice of a larger one among them.
    ///
    /// # Errors
    ///
    /// The text is no host name, with the [`HostNameReason`] and the index of the character, the
    /// label or the name it names, a label that `refuse_idn` refuses among them.
    pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<HostName, HostNameParserError> {
        let mut forms = Forms::new();
        self.judge(text.as_ref(), &mut forms).map_err(Self::error)?;
        Ok(HostName::from_forms(&forms))
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<HostName> {
        let mut forms = Forms::new();
        self.judge(text.as_ref(), &mut forms).ok()?;
        Some(HostName::from_forms(&forms))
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
    ) -> Result<&'t str, HostNameParserError> {
        let text = text.as_ref();
        self.judge(text, &mut Forms::new()).map_err(Self::error)?;
        Ok(judged_str(text))
    }

    /// What [`read_str`](Self::read_str) answers, or `None` where it refuses.
    #[must_use]
    pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
        let text = text.as_ref();
        self.judge(text, &mut Forms::new()).ok()?;
        Some(judged_str(text))
    }

    /// Reads the text and answers what the caller's function makes of the text as given and
    /// whether the name holds an A-label or a U-label. Where it holds none, the name's two forms
    /// are the text with ASCII's letters in lower case. The function is called once, after the text
    /// is judged, and never for a text refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, bool) -> V,
    ) -> Result<V, HostNameParserError> {
        let text = text.as_ref();
        let mut forms = Forms::new();
        self.judge(text, &mut forms).map_err(Self::error)?;
        Ok(value(judged_str(text), forms.internationalized))
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls the
    /// function only for a text it reads.
    pub fn try_read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, bool) -> V,
    ) -> Option<V> {
        let text = text.as_ref();
        let mut forms = Forms::new();
        self.judge(text, &mut forms).ok()?;
        Some(value(judged_str(text), forms.internationalized))
    }

    /// Whether [`read`](Self::read) reads the text. It makes no error, and allocates nothing for a
    /// name whose labels NFC's quick check settles, as the format says under Allocation.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.judge(text.as_ref(), &mut Forms::new()).is_ok()
    }

    /// Appends the name's U-label form, [`HostName::unicode`], which the format's
    /// [`read`](Self::read) gives back as an equal name.
    ///
    /// # Errors
    ///
    /// `refuse_idn` refuses the name, which holds a U-label, as the read of the text the write
    /// would have appended refuses it: [`HostNameReason::InternationalizedLabel`], with the index
    /// of the first such label in the name's U-labels, [`HostName::unicode`]. Nothing is appended.
    pub fn write<S: Sink>(&self, sink: &mut S, name: &HostName) -> Result<(), HostNameParserError> {
        if self.held(name.is_internationalized()) {
            return Err(self.refused(name));
        }
        sink.append(name.unicode());
        Ok(())
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged under every option. A name's A-label form is written
    /// so, and a name's parts are its text.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text. Nothing is appended.
    pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), HostNameParserError> {
        self.judge(text.as_bytes(), &mut Forms::new())
            .map_err(Self::error)?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the name. It spells nothing and allocates nothing.
    #[must_use]
    pub fn is_writable(&self, name: &HostName) -> bool {
        !self.held(name.is_internationalized())
    }

    /// Whether [`write_str`](Self::write_str) writes the text, which is where
    /// [`is_valid`](Self::is_valid) is true.
    #[must_use]
    pub fn is_writable_str(&self, text: &str) -> bool {
        self.is_valid(text)
    }
}

impl Default for HostNameFormat {
    /// [`HostNameFormat::STANDARD`].
    fn default() -> Self {
        Self::STANDARD
    }
}

impl HostNameFormatBuilder {
    /// Where `true`, refuses a name with an A-label or a U-label, reading a name of ASCII labels
    /// alone that are no A-labels. Where `false`, or not set, reads any name.
    pub const fn refuse_idn(mut self, refuse: bool) -> Self {
        self.refuse_idn = refuse;
        self
    }

    /// Makes the format. An option given as its default is held as one left out.
    ///
    /// # Errors
    ///
    /// None: no option of this format admits nothing. It is a `Result` so that a format is made
    /// as every other is, and an option that does can be added.
    pub const fn build(self) -> Result<HostNameFormat, BuildError> {
        Ok(HostNameFormat {
            refuse_idn: self.refuse_idn,
        })
    }
}
