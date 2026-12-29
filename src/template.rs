//! URI Templates, RFC 6570: read by section 2's grammar, Level 4's, as section 2 asks of a
//! processor of any level, and expanded by section 3.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use ltr8_unicode_units::{is_longer_than_code_points_bytes, is_shorter_than_code_points_bytes};

use crate::address::judged_str;
use crate::error::{BuildError, at, code_enum, count_of, length_message};
use crate::iri::{is_sub_delim, is_ucs_or_private, is_unreserved};
use crate::sink::Sink;
use crate::text::{decode, hex_value};

code_enum! {
    /// Why a text is refused as a URI Template. It is read from the left: a literal character, a
    /// `%` and two hexadecimal digits, or an expression, which runs from its `{` to the first `}`
    /// after it, found before its content is judged.
    UriTemplateReason, code, "reason" {
        /// Outside an expression, an ASCII character that section 2.1's `literals` exclude: a
        /// control, a space, `"`, `'`, `<`, `>`, `\\`, `^`, `` ` ``, `|` or `}`. The index is that
        /// character.
        Literal = "LITERAL" => "a character that a literal does not hold",
        /// Outside an expression, a character beyond ASCII that is neither `ucschar` nor
        /// `iprivate`: a control, a noncharacter, a lone surrogate or an octet of no character. The
        /// index is that character.
        NotUcschar = "NOT_UCSCHAR" => "a character beyond ASCII that is no ucschar or iprivate",
        /// A `%` not followed by two hexadecimal digits, outside an expression or, within it, in a
        /// name. The index is the `%`.
        PercentEncoding = "PERCENT_ENCODING" => "a percent sign that no two hexadecimal digits follow",
        /// A `{` with no `}` after it. The index is the `{`.
        UnclosedExpression = "UNCLOSED_EXPRESSION" => "an expression that is not closed",
        /// An expression beginning `=`, `,`, `!`, `@` or `|`, section 2.2's `op-reserve`. The index
        /// is that character.
        ReservedOperator = "RESERVED_OPERATOR" => "an operator that is reserved",
        /// An empty name; where a name is read, or after it, a character other than a `varchar`,
        /// `.`, `:`, `*` or `,`; a `.` first in a name, after another `.`, or last. The index is
        /// that character, the one ending an empty name, or the `.`.
        VariableName = "VARIABLE_NAME" => "a variable name that is empty or holds a character it may not",
        /// After `:`, other than a digit 1 to 9; after `*`, or `:` and at most four digits, other
        /// than `,` or the expression's end. The index is that character.
        Modifier = "MODIFIER" => "a modifier that is not a prefix of one to four digits or an explode",
    }
}

code_enum! {
    /// The option that a template's text or a template breaks.
    UriTemplateConstraint, name, "option" {
        /// The text is shorter than `min_length`.
        MinLength = "min_length" => "the text is shorter than min_length",
        /// The text is longer than `max_length`, which is 8,192 where it is not set.
        MaxLength = "max_length" => "the text is longer than max_length",
        /// The template's level is above `max_level`.
        MaxLevel = "max_level" => "the template's level is above max_level",
    }
}

/// A text refused as a URI Template, or a text or a template that a format's options refuse: what
/// every read and write of a [`UriTemplateFormat`] answers when it refuses.
///
/// It holds nothing of the text, so it is safe to log: a reason and an index, which length, the
/// text's count of code points and the bound, or the level's bound. Every variant is
/// `#[non_exhaustive]`, and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{UriTemplateParserError, UriTemplateReason};
/// let _ = UriTemplateParserError::Syntax { reason: UriTemplateReason::Literal, index: 0 };
/// ```
///
/// ```compile_fail,E0639
/// use ltr8_internet::{UriTemplateConstraint, UriTemplateParserError};
/// let _ = UriTemplateParserError::Bound { constraint: UriTemplateConstraint::MaxLevel, bound: 1 };
/// ```
///
/// ```
/// use ltr8_internet::{UriTemplateParserError, UriTemplateReason};
/// fn f(error: UriTemplateParserError) -> Option<(UriTemplateReason, usize)> {
///     match error {
///         UriTemplateParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         UriTemplateParserError::Length { .. } => None,
///         UriTemplateParserError::Bound { .. } => None,
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{UriTemplateParserError, UriTemplateReason};
/// fn f(error: UriTemplateParserError) -> Option<(UriTemplateReason, usize)> {
///     match error {
///         UriTemplateParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         UriTemplateParserError::Length { .. } => None,
///         UriTemplateParserError::Bound { .. } => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UriTemplateParserError {
    /// The text is no URI Template.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: UriTemplateReason,
        /// Where, in bytes from the start of the text given, which stands before a character.
        index: usize,
    },
    /// The text is of a length that `min_length` or `max_length` refuses, which is judged first.
    #[non_exhaustive]
    Length {
        /// Which bound: [`UriTemplateConstraint::MinLength`] or
        /// [`UriTemplateConstraint::MaxLength`].
        constraint: UriTemplateConstraint,
        /// The text's length in code points, each ill-formed subpart of UTF-8 one. It is counted
        /// only where this error is made: a quiet read and a check count no further than the
        /// bound.
        count: u64,
        /// The bound in force, in code points: the option's figure, and nothing of the text.
        bound: u64,
    },
    /// The template's level is above `max_level`.
    #[non_exhaustive]
    Bound {
        /// Which bound: [`UriTemplateConstraint::MaxLevel`].
        constraint: UriTemplateConstraint,
        /// The format's `max_level`, 1 to 3: its figure, and nothing of the text.
        bound: u8,
    },
}

impl fmt::Display for UriTemplateParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::Length { constraint, .. } => length_message(f, constraint.name()),
            Self::Bound { constraint, .. } => {
                write!(f, "the {} option refuses it", constraint.name())
            }
        }
    }
}

impl Error for UriTemplateParserError {}

code_enum! {
    /// Why an expansion is refused.
    ExpansionReason, code, "reason" {
        /// A prefix modifier on a variable that is defined as a list or a map. RFC 6570 section
        /// 2.4.1 says only that a prefix is not applicable to one, and the library refuses it.
        PrefixOfComposite = "PREFIX_OF_COMPOSITE" => "a prefix of a list or a map",
    }
}

/// An expansion refused.
///
/// The variant is `#[non_exhaustive]`, and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{ExpansionError, ExpansionReason};
/// let _ = ExpansionError::Refused { reason: ExpansionReason::PrefixOfComposite, index: 0 };
/// ```
///
/// ```
/// use ltr8_internet::{ExpansionError, ExpansionReason};
/// fn f(error: ExpansionError) -> Option<(ExpansionReason, usize)> {
///     match error {
///         ExpansionError::Refused { reason, index, .. } => Some((reason, index)),
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{ExpansionError, ExpansionReason};
/// fn f(error: ExpansionError) -> (ExpansionReason, usize) {
///     match error {
///         ExpansionError::Refused { reason, index, .. } => (reason, index),
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExpansionError {
    /// The template cannot be expanded with these variables.
    #[non_exhaustive]
    Refused {
        /// What is wrong.
        reason: ExpansionReason,
        /// Where the variable's name stands in the template, in bytes.
        index: usize,
    },
}

impl fmt::Display for ExpansionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
        }
    }
}

impl Error for ExpansionError {}

/// The value of a variable: a string, a list of strings, or a map of names to strings in an order
/// the caller gives, since section 2.4.2 leaves the order to the caller. A list or a map that is
/// empty is undefined, as a name that is not defined is (section 2.3).
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::Value;
/// fn f(value: &Value) -> u8 {
///     match value {
///         Value::String(_) => 0,
///         Value::List(_) => 1,
///         Value::Map(_) => 2,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::Value;
/// fn f(value: &Value) -> u8 {
///     match value {
///         Value::String(_) => 0,
///         Value::List(_) => 1,
///         Value::Map(_) => 2,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Value {
    /// A string, which is a string and never a list of its characters.
    String(String),
    /// A list of strings.
    List(Vec<String>),
    /// A map: pairs of a name and a value, in the order the expansion writes them.
    Map(Vec<(String, String)>),
}

type Fault = (UriTemplateReason, usize);

/// Where the names of a template stand, as a scan finds them: counted in a first read, which is
/// all that a question of whether needs, and recorded in a second into room made for them.
enum Names {
    Count(usize),
    Record(Vec<u32>),
}

impl Names {
    fn push(&mut self, start: u32) {
        match self {
            Self::Count(count) => *count += 1,
            Self::Record(names) => names.push(start),
        }
    }
}

const fn is_varchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_literal(b: u8) -> bool {
    // Section 2.1's literals among US-ASCII, a `%` apart.
    matches!(b, b'!' | b'#' | b'$' | b'&' | b'(' | b')' | b'*' | b'+' | b',' | b'-' | b'.' | b'/'
        | b'0'..=b'9' | b':' | b';' | b'=' | b'?' | b'@' | b'A'..=b'Z' | b'[' | b']' | b'_'
        | b'a'..=b'z' | b'~')
}

fn is_pct(t: &[u8], i: usize, to: usize) -> bool {
    i + 2 < to && hex_value(t[i + 1]) < 16 && hex_value(t[i + 2]) < 16
}

/// What an expression holds: its level and, one by one, the places of its names.
fn expression(t: &[u8], mut i: usize, to: usize, names: &mut Names) -> Result<u8, Fault> {
    let mut level = 1u8;
    match t.get(i).filter(|_| i < to) {
        Some(b'+' | b'#') => {
            level = 2;
            i += 1;
        }
        Some(b'.' | b'/' | b';' | b'?' | b'&') => {
            level = 3;
            i += 1;
        }
        Some(b'=' | b',' | b'!' | b'@' | b'|') => {
            return Err((UriTemplateReason::ReservedOperator, i));
        }
        _ => {}
    }
    let mut count = 0usize;
    loop {
        let start = i;
        let (mut dot, mut needs) = (None, true);
        while i < to {
            let b = t[i];
            if b == b'%' {
                if !is_pct(t, i, to) {
                    return Err((UriTemplateReason::PercentEncoding, i));
                }
                i += 3;
            } else if is_varchar(b) {
                i += 1;
            } else if b == b'.' {
                if needs {
                    return Err((UriTemplateReason::VariableName, i));
                }
                dot = Some(i);
                i += 1;
                needs = true;
                continue;
            } else {
                break;
            }
            needs = false;
        }
        if i == start {
            return Err((UriTemplateReason::VariableName, i));
        }
        if needs {
            return Err((UriTemplateReason::VariableName, dot.unwrap_or(i)));
        }
        names.push(start as u32);
        count += 1;
        let mut modified = false;
        if i < to && t[i] == b':' {
            modified = true;
            i += 1;
            if i == to || !(b'1'..=b'9').contains(&t[i]) {
                return Err((UriTemplateReason::Modifier, i));
            }
            i += 1;
            let mut more = 0;
            while i < to && more < 3 && t[i].is_ascii_digit() {
                i += 1;
                more += 1;
            }
        } else if i < to && t[i] == b'*' {
            modified = true;
            i += 1;
        }
        if modified {
            level = 4;
        }
        if i == to {
            return Ok(if count > 1 { level.max(3) } else { level });
        }
        if t[i] != b',' {
            let reason = if modified {
                UriTemplateReason::Modifier
            } else {
                UriTemplateReason::VariableName
            };
            return Err((reason, i));
        }
        i += 1;
    }
}

/// Judges the template from the left. Its names are in the order of their use, each as often as
/// it is used.
fn scan(t: &[u8], names: &mut Names) -> Result<u8, Fault> {
    let (mut level, mut i, n) = (1u8, 0usize, t.len());
    while i < n {
        let b = t[i];
        if b == b'{' {
            let Some(close) = t[i + 1..]
                .iter()
                .position(|&b| b == b'}')
                .map(|at| i + 1 + at)
            else {
                return Err((UriTemplateReason::UnclosedExpression, i));
            };
            level = level.max(expression(t, i + 1, close, names)?);
            i = close + 1;
        } else if b == b'%' {
            if !is_pct(t, i, n) {
                return Err((UriTemplateReason::PercentEncoding, i));
            }
            i += 3;
        } else if b < 0x80 {
            if !is_literal(b) {
                return Err((UriTemplateReason::Literal, i));
            }
            i += 1;
        } else {
            let (c, size) = decode(t, i);
            if !is_ucs_or_private(c) {
                return Err((UriTemplateReason::NotUcschar, i));
            }
            i += size;
        }
    }
    Ok(level)
}

/// Where the name that starts at `start` ends: a name is followed by what an expression says next,
/// and none of a name's own characters is one of these.
fn name_end(t: &[u8], start: u32) -> usize {
    let start = start as usize;
    t[start..]
        .iter()
        .position(|b| matches!(b, b',' | b':' | b'*' | b'}'))
        .map_or(t.len(), |at| start + at)
}

/// What marks the place of a name that an earlier one repeats. A name starts before the last octet
/// of a text of at most 262,144, which is 65,536 code points of four octets, so no name stands
/// there.
const REPEAT: u32 = u32::MAX;

/// The names of the template in the order of their first use, each once, in room for them alone.
fn first_uses(t: &[u8], mut names: Vec<u32>) -> Box<[u32]> {
    let name = |&start: &u32| &t[start as usize..name_end(t, start)];
    if names.len() > 1 {
        // The places are of 32 bits. The order that sorts them is of 16: a name is at least one
        // character and a separator, so a text of 65,536 code points has fewer than 65,536 of them.
        let mut order: Vec<u16> = (0..names.len() as u16).collect();
        // A stable sort keeps the earlier of two equal names first, and the later is the repeat.
        order.sort_by(|&a, &b| name(&names[usize::from(a)]).cmp(name(&names[usize::from(b)])));
        let mut any = false;
        // Each name is compared with the first of those equal to it, which is not marked.
        let mut first = usize::from(order[0]);
        for &next in &order[1..] {
            let next = usize::from(next);
            if name(&names[first]) == name(&names[next]) {
                names[next] = REPEAT;
                any = true;
            } else {
                first = next;
            }
        }
        if any {
            names.retain(|&start| start != REPEAT);
            return Box::from(names.as_slice());
        }
    }
    names.into_boxed_slice()
}

/// A URI Template: the text, its level and where the names of its variables stand.
///
/// Two templates are equal when their texts are.
///
/// ```
/// use ltr8_internet::UriTemplateFormat;
///
/// let template = UriTemplateFormat::STANDARD.read("/search{?q,page:2}{&q}")?;
/// assert_eq!(template.level(), 4);
/// assert_eq!(template.variables().collect::<Vec<_>>(), ["q", "page"]);
/// # Ok::<(), ltr8_internet::UriTemplateParserError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UriTemplate {
    text: Box<str>,
    level: u8,
    /// Where each name starts in the text, once. A text is at most 65,536 code points, which is
    /// 262,144 octets, so a start fits 32 bits, and the name ends where the text next says.
    variables: Box<[u32]>,
}

impl UriTemplate {
    /// The lowest of RFC 6570 section 1.2's levels that holds the template, 1 to 4.
    #[must_use]
    pub const fn level(&self) -> u8 {
        self.level
    }

    /// The names of the variables in the order of their first use, each once, as written: a
    /// percent-encoded triplet in a name is part of it.
    #[must_use]
    pub fn variables(&self) -> Variables<'_> {
        Variables {
            text: &self.text,
            names: self.variables.iter(),
        }
    }

    /// Expands the template with the variables, as RFC 6570 section 3 says. The function is asked
    /// each name, as often as the template uses it, and answers its value or none where the
    /// variable is undefined. The expansion is written whole, and is not limited: its size is the
    /// template's and the values'.
    ///
    /// # Errors
    ///
    /// A prefix modifier is on a variable that is a list or a map: [`ExpansionReason`].
    ///
    /// ```
    /// use ltr8_internet::{UriTemplateFormat, Value};
    ///
    /// let template = UriTemplateFormat::STANDARD.read("{/list*,path:4}{?x,y}")?;
    /// let text = template.expand(|name| match name {
    ///     "list" => Some(Value::List(vec!["red".into(), "green".into()])),
    ///     "path" => Some(Value::String("/foo/bar".into())),
    ///     "x" => Some(Value::String("1024".into())),
    ///     _ => None,
    /// })?;
    /// assert_eq!(text, "/red/green/%2Ffoo?x=1024");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn expand(
        &self,
        variables: impl Fn(&str) -> Option<Value>,
    ) -> Result<String, ExpansionError> {
        let t = self.text.as_bytes();
        let mut out = String::new();
        let mut i = 0;
        while i < t.len() {
            if t[i] == b'{' {
                // The text is a template, so the expression is closed.
                let close = t[i..]
                    .iter()
                    .position(|&b| b == b'}')
                    .map_or(t.len(), |at| i + at);
                expand_expression(&self.text, i + 1, close, &variables, &mut out)?;
                i = close + 1;
            } else if t[i] < 0x80 {
                out.push(char::from(t[i]));
                i += 1;
            } else {
                let (c, size) = decode(t, i);
                if let Some(c) = char::from_u32(c) {
                    let mut buffer = [0u8; 4];
                    for &b in c.encode_utf8(&mut buffer).as_bytes() {
                        push_pct(&mut out, b);
                    }
                }
                i += size;
            }
        }
        out.shrink_to_fit();
        Ok(out)
    }
}

/// The names of a template in the order of their first use.
#[derive(Debug, Clone)]
pub struct Variables<'a> {
    text: &'a str,
    names: core::slice::Iter<'a, u32>,
}

impl<'a> Iterator for Variables<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let &start = self.names.next()?;
        Some(&self.text[start as usize..name_end(self.text.as_bytes(), start)])
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.names.size_hint()
    }
}

impl ExactSizeIterator for Variables<'_> {}

impl core::iter::FusedIterator for Variables<'_> {}

impl fmt::Display for UriTemplate {
    /// The text as it was read, padded as a `String` is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.text)
    }
}

fn push_pct(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(DIGITS[usize::from(byte >> 4)]));
    out.push(char::from(DIGITS[usize::from(byte & 15)]));
}

/// A value's characters as the operator passes them: unreserved characters, and reserved ones and a
/// `%` with two hexadecimal digits where the operator is `+` or `#`. Every other character is its
/// UTF-8 octets, percent-encoded.
fn encode(value: &str, reserved: bool, out: &mut String) {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            let passes = is_unreserved(b)
                || (reserved
                    && (is_sub_delim(b)
                        || matches!(b, b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@')));
            if passes {
                out.push(char::from(b));
            } else if reserved
                && b == b'%'
                && i + 2 < bytes.len()
                && hex_value(bytes[i + 1]) < 16
                && hex_value(bytes[i + 2]) < 16
            {
                out.push_str(&value[i..i + 3]);
                i += 3;
                continue;
            } else {
                push_pct(out, b);
            }
            i += 1;
        } else {
            let (_, size) = decode(bytes, i);
            for &b in &bytes[i..i + size] {
                push_pct(out, b);
            }
            i += size;
        }
    }
}

/// An operator's row of RFC 6570 Appendix A's table.
struct Operator {
    first: &'static str,
    separator: &'static str,
    named: bool,
    if_empty: &'static str,
    reserved: bool,
}

fn operator(op: u8) -> Operator {
    let row = |first, separator, named, if_empty, reserved| Operator {
        first,
        separator,
        named,
        if_empty,
        reserved,
    };
    match op {
        b'+' => row("", ",", false, "", true),
        b'.' => row(".", ".", false, "", false),
        b'/' => row("/", "/", false, "", false),
        b';' => row(";", ";", true, "", false),
        b'?' => row("?", "&", true, "=", false),
        b'&' => row("&", "&", true, "=", false),
        b'#' => row("#", ",", false, "", true),
        _ => row("", ",", false, "", false),
    }
}

fn expand_expression(
    text: &str,
    start: usize,
    to: usize,
    variables: &impl Fn(&str) -> Option<Value>,
    out: &mut String,
) -> Result<(), ExpansionError> {
    let body = text.as_bytes();
    let (op, mut i) = match body[start] {
        b @ (b'+' | b'#' | b'.' | b'/' | b';' | b'?' | b'&') => (b, start + 1),
        _ => (0, start),
    };
    let row = operator(op);
    let mut defined = false;
    while i <= to {
        let end = body[i..to]
            .iter()
            .position(|&b| b == b',')
            .map_or(to, |at| i + at);
        let spec = &text[i..end];
        let (name, prefix, explode) = match spec.split_once(':') {
            Some((name, length)) => (name, length.parse::<usize>().unwrap_or(0), false),
            None => (
                spec.strip_suffix('*').unwrap_or(spec),
                0,
                spec.ends_with('*'),
            ),
        };
        let at_name = i;
        i = end + 1;
        let value = match variables(name) {
            None => continue,
            Some(Value::List(list)) if list.is_empty() => continue,
            Some(Value::Map(map)) if map.is_empty() => continue,
            Some(value) => value,
        };
        if prefix > 0 && !matches!(value, Value::String(_)) {
            return Err(ExpansionError::Refused {
                reason: ExpansionReason::PrefixOfComposite,
                index: at_name,
            });
        }
        out.push_str(if defined { row.separator } else { row.first });
        defined = true;
        match value {
            Value::String(value) => {
                if row.named {
                    out.push_str(name);
                    if value.is_empty() {
                        out.push_str(row.if_empty);
                        continue;
                    }
                    out.push('=');
                }
                let cut = if prefix > 0 {
                    value
                        .char_indices()
                        .nth(prefix)
                        .map_or(value.len(), |(at, _)| at)
                } else {
                    value.len()
                };
                encode(&value[..cut], row.reserved, out);
            }
            Value::List(list) => {
                if !explode {
                    if row.named {
                        out.push_str(name);
                        out.push('=');
                    }
                    for (at, member) in list.iter().enumerate() {
                        if at > 0 {
                            out.push(',');
                        }
                        encode(member, row.reserved, out);
                    }
                } else {
                    for (at, member) in list.iter().enumerate() {
                        if at > 0 {
                            out.push_str(row.separator);
                        }
                        if row.named {
                            out.push_str(name);
                            if member.is_empty() {
                                out.push_str(if op == b'?' || op == b'&' { "=" } else { "" });
                            } else {
                                out.push('=');
                                encode(member, row.reserved, out);
                            }
                        } else {
                            encode(member, row.reserved, out);
                        }
                    }
                }
            }
            Value::Map(map) => {
                if !explode {
                    if row.named {
                        out.push_str(name);
                        out.push('=');
                    }
                    for (at, (key, member)) in map.iter().enumerate() {
                        if at > 0 {
                            out.push(',');
                        }
                        encode(key, row.reserved, out);
                        out.push(',');
                        encode(member, row.reserved, out);
                    }
                } else {
                    for (at, (key, member)) in map.iter().enumerate() {
                        if at > 0 {
                            out.push_str(row.separator);
                        }
                        // Section 3.2.1: a pair's name is encoded as its value is, and an empty
                        // value is the name alone but in form-style parameters.
                        encode(key, row.reserved, out);
                        if member.is_empty() {
                            out.push_str(if op == b'?' || op == b'&' { "=" } else { "" });
                        } else {
                            out.push('=');
                            encode(member, row.reserved, out);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// 8,192 code points, the longest text that a read admits where no option says otherwise.
const MAX_LENGTH: u64 = 8192;
/// 65,536 code points, the most that `max_length` may be: eight times the default.
const UPPER_BOUND: u64 = 8 * MAX_LENGTH;

/// Why a text is refused, before the error is made: the error's count is made only for `read`.
enum Judged {
    Short,
    Long,
    Syntax(Fault),
    Level,
}

/// Reads and writes a URI Template's text, under options that limit the length of the text and
/// the level: one value for both directions. Its expansion is no write of its text, and stays on
/// [`UriTemplate::expand`].
///
/// | Option | Admits |
/// |---|---|
/// | `min_length` | a text of at least this many code points, 0 or more |
/// | `max_length` | a text of at most this many code points, 0 to 65,536, and 8,192 where it is not set |
/// | `max_level` | a template of at most this level, 1 to 4, and 4 where it is not set |
///
/// The length is judged first, before the text is parsed, and a text of a length the options
/// refuse is refused for that, as [`UriTemplateParserError::Length`], whatever else is wrong with
/// it. The level is judged once the text is a template, as [`UriTemplateParserError::Bound`]. A
/// length is a limit on a text that is read: an expansion is written, and is not limited. Options
/// make no format where `max_level` is outside 1 to 4, `max_length` is above 65,536, or
/// `min_length` is above `max_length`, set or by default.
///
/// A template is its text as written, and two are equal when their texts are. A write appends
/// that text, where this format's read reads it, and refuses it, as the read does, where it does
/// not, as a template of a higher level may be. Two formats made of the same options, once
/// resolved, are equal, and equal formats answer every text alike: an option given at its default
/// is held as one left out.
///
/// ```
/// use ltr8_internet::{UriTemplateConstraint, UriTemplateFormat, UriTemplateParserError};
///
/// static SIMPLE: UriTemplateFormat = match UriTemplateFormat::builder().max_level(2).build() {
///     Ok(format) => format,
///     Err(_) => panic!("options that admit something"),
/// };
///
/// assert!(SIMPLE.is_valid("{+path}/here"));
/// assert!(matches!(
///     SIMPLE.read("{?q}"),
///     Err(UriTemplateParserError::Bound {
///         constraint: UriTemplateConstraint::MaxLevel,
///         bound: 2,
///         ..
///     }),
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UriTemplateFormat {
    min_length: u64,
    max_length: u64,
    max_level: u8,
}

/// The options of a [`UriTemplateFormat`], set one at a time. A setter that is called twice keeps
/// the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct UriTemplateFormatBuilder {
    min_length: Option<u64>,
    max_length: Option<u64>,
    max_level: Option<u8>,
}

impl UriTemplateFormat {
    /// The format with no option set: a template of up to 8,192 code points, of any level.
    pub const STANDARD: Self = Self {
        min_length: 0,
        max_length: MAX_LENGTH,
        max_level: 4,
    };

    /// Begins a format whose options are set one at a time.
    pub const fn builder() -> UriTemplateFormatBuilder {
        UriTemplateFormatBuilder {
            min_length: None,
            max_length: None,
            max_level: None,
        }
    }

    /// The fewest code points a text may have: 0 where `min_length` is not set.
    #[must_use]
    pub const fn min_length(&self) -> u64 {
        self.min_length
    }

    /// The most code points a text may have, in force: 8,192 where `max_length` is not set.
    #[must_use]
    pub const fn max_length(&self) -> u64 {
        self.max_length
    }

    /// The highest of RFC 6570's levels admitted: 4 where `max_level` is not set.
    #[must_use]
    pub const fn max_level(&self) -> u8 {
        self.max_level
    }

    /// Judges the text: its length in code points first, `min_length` first, then the grammar,
    /// then the level. A text of `n` octets is of `n / 4` to `n` code points, so the length settles
    /// most texts and the rest is read no further than the bound.
    fn judge(&self, t: &[u8], names: &mut Names) -> Result<u8, Judged> {
        if is_shorter_than_code_points_bytes(t, figure(self.min_length)) {
            return Err(Judged::Short);
        }
        if is_longer_than_code_points_bytes(t, figure(self.max_length)) {
            return Err(Judged::Long);
        }
        let level = scan(t, names).map_err(Judged::Syntax)?;
        if level > self.max_level {
            return Err(Judged::Level);
        }
        Ok(level)
    }

    /// The error of a text refused, its count made here and only here.
    fn error(&self, t: &[u8], judged: Judged) -> UriTemplateParserError {
        match judged {
            Judged::Short => UriTemplateParserError::Length {
                constraint: UriTemplateConstraint::MinLength,
                count: count_of(t),
                bound: self.min_length,
            },
            Judged::Long => UriTemplateParserError::Length {
                constraint: UriTemplateConstraint::MaxLength,
                count: count_of(t),
                bound: self.max_length,
            },
            Judged::Syntax((reason, index)) => UriTemplateParserError::Syntax { reason, index },
            Judged::Level => UriTemplateParserError::Bound {
                constraint: UriTemplateConstraint::MaxLevel,
                bound: self.max_level,
            },
        }
    }

    fn checked(&self, t: &[u8]) -> Result<u8, UriTemplateParserError> {
        self.judge(t, &mut Names::Count(0))
            .map_err(|judged| self.error(t, judged))
    }

    /// The template of a text judged, of `count` names: the second read finds it so, and records
    /// the names.
    fn template(t: &[u8], level: u8, count: usize) -> UriTemplate {
        let mut recorded = Names::Record(Vec::with_capacity(count));
        let _ = scan(t, &mut recorded);
        let Names::Record(names) = recorded else {
            unreachable!("a record is recorded")
        };
        UriTemplate {
            text: Box::from(judged_str(t)),
            level,
            variables: first_uses(t, names),
        }
    }

    /// Reads the text to a template.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes from the start of the text given, a slice of a larger one among them.
    ///
    /// # Errors
    ///
    /// The text is of a length that the options refuse, or no template, with the
    /// [`UriTemplateReason`] and its index, or one of a level above `max_level`.
    pub fn read<T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &T,
    ) -> Result<UriTemplate, UriTemplateParserError> {
        let t = text.as_ref();
        let mut counted = Names::Count(0);
        let level = self
            .judge(t, &mut counted)
            .map_err(|judged| self.error(t, judged))?;
        let Names::Count(count) = counted else {
            unreachable!("a count is counted")
        };
        Ok(Self::template(t, level, count))
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error, and
    /// counts no further than a bound.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<UriTemplate> {
        let t = text.as_ref();
        let mut counted = Names::Count(0);
        let level = self.judge(t, &mut counted).ok()?;
        let Names::Count(count) = counted else {
            unreachable!("a count is counted")
        };
        Some(Self::template(t, level, count))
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
    ) -> Result<&'t str, UriTemplateParserError> {
        let t = text.as_ref();
        self.checked(t)?;
        Ok(judged_str(t))
    }

    /// What [`read_str`](Self::read_str) answers, or `None` where it refuses.
    #[must_use]
    pub fn try_read_str<'t, T: AsRef<[u8]> + ?Sized>(&self, text: &'t T) -> Option<&'t str> {
        let t = text.as_ref();
        self.judge(t, &mut Names::Count(0)).ok()?;
        Some(judged_str(t))
    }

    /// Reads the text and answers what the caller's function makes of the text as given and the
    /// template's level, 1 to 4. The function is called once, after the text is judged by every
    /// option, and never for a text refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, u8) -> V,
    ) -> Result<V, UriTemplateParserError> {
        let t = text.as_ref();
        let level = self.checked(t)?;
        Ok(value(judged_str(t), level))
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls the
    /// function only for a text it reads.
    pub fn try_read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, u8) -> V,
    ) -> Option<V> {
        let t = text.as_ref();
        let level = self.judge(t, &mut Names::Count(0)).ok()?;
        Some(value(judged_str(t), level))
    }

    /// Whether [`read`](Self::read) reads the text. It makes no error and allocates nothing.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.judge(text.as_ref(), &mut Names::Count(0)).is_ok()
    }

    /// Appends the template's text, which the format's [`read`](Self::read) gives back as an
    /// equal template, where the read reads it.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the template's text, which a template read under wider
    /// options may give. Nothing is appended.
    pub fn write<S: Sink>(
        &self,
        sink: &mut S,
        template: &UriTemplate,
    ) -> Result<(), UriTemplateParserError> {
        self.write_str(sink, &template.text)
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged under every option. A template's parts are its text.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text. Nothing is appended.
    pub fn write_str<S: Sink>(
        &self,
        sink: &mut S,
        text: &str,
    ) -> Result<(), UriTemplateParserError> {
        self.checked(text.as_bytes())?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the template. It spells nothing.
    #[must_use]
    pub fn is_writable(&self, template: &UriTemplate) -> bool {
        self.is_valid(&*template.text)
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

impl Default for UriTemplateFormat {
    /// [`UriTemplateFormat::STANDARD`].
    fn default() -> Self {
        Self::STANDARD
    }
}

impl UriTemplateFormatBuilder {
    /// Admits a text of at least this many code points.
    pub const fn min_length(mut self, code_points: u64) -> Self {
        self.min_length = Some(code_points);
        self
    }

    /// Admits a text of at most this many code points, which is 0 to 65,536.
    pub const fn max_length(mut self, code_points: u64) -> Self {
        self.max_length = Some(code_points);
        self
    }

    /// Admits a template of at most this level, which is 1 to 4.
    pub const fn max_level(mut self, level: u8) -> Self {
        self.max_level = Some(level);
        self
    }

    /// Makes the format.
    ///
    /// # Errors
    ///
    /// Options make no format in the cases that [`UriTemplateFormat`] lists. The error says which,
    /// and names the first it finds, in this order: `max_length`, `min_length`, `max_level`.
    pub const fn build(self) -> Result<UriTemplateFormat, BuildError> {
        let max = match self.max_length {
            Some(max) => max,
            None => MAX_LENGTH,
        };
        if max > UPPER_BOUND {
            return Err(BuildError("max_length is above 65536, the most there is"));
        }
        let min = match self.min_length {
            Some(min) => min,
            None => 0,
        };
        if min > max {
            return Err(BuildError("min_length is above max_length"));
        }
        let level = match self.max_level {
            Some(level) => level,
            None => 4,
        };
        if level < 1 || level > 4 {
            return Err(BuildError("max_level is outside 1 to 4"));
        }
        Ok(UriTemplateFormat {
            min_length: min,
            max_length: max,
            max_level: level,
        })
    }
}
