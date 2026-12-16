//! URI Templates, RFC 6570: read by section 2's grammar, Level 4's, as section 2 asks of a
//! processor of any level, and expanded by section 3.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use ltr8_unicode_units::{is_longer_than_code_points_bytes, is_shorter_than_code_points_bytes};

use crate::error::{BuildError, at, code_enum, refusal_error};
use crate::iri::{is_sub_delim, is_ucs_or_private, is_unreserved};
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

refusal_error! {
    /// A text refused as a URI Template, or a text or a template that a parser's options refuse.
    ///
    /// A refusal holds nothing of the text. Both variants are `#[non_exhaustive]`:
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{UriTemplateParserError, UriTemplateReason};
    /// let _ = UriTemplateParserError::Syntax { reason: UriTemplateReason::Literal, index: 0 };
    /// ```
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{UriTemplateConstraint, UriTemplateParserError};
    /// let _ = UriTemplateParserError::Constraint { constraint: UriTemplateConstraint::MaxLevel };
    /// ```
    ///
    /// ```
    /// use ltr8_internet::{UriTemplateParserError, UriTemplateReason};
    /// fn f(error: UriTemplateParserError) -> Option<(UriTemplateReason, usize)> {
    ///     match error {
    ///         UriTemplateParserError::Syntax { reason, index, .. } => Some((reason, index)),
    ///         _ => None,
    ///     }
    /// }
    /// ```
    UriTemplateParserError, UriTemplateReason, UriTemplateConstraint, usize,
    "The text is no URI Template.",
    "The text is of a length that the options refuse, or a template that they refuse."
}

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
/// use ltr8_internet::UriTemplate;
///
/// let template = UriTemplate::parse("/search{?q,page:2}{&q}")?;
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
    /// Reads a URI Template with no option: a text of at most 8,192 code points, of any level.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes.
    ///
    /// # Errors
    ///
    /// The text is no URI Template, with the [`UriTemplateReason`] and its index, or it is longer
    /// than 8,192 code points.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, UriTemplateParserError> {
        UriTemplateParser::ANY.parse(text)
    }

    /// Whether the text is a template that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
        UriTemplateParser::ANY.is_valid(text)
    }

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
    /// use ltr8_internet::{UriTemplate, Value};
    ///
    /// let template = UriTemplate::parse("{/list*,path:4}{?x,y}")?;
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
const MAX_LENGTH: usize = 8192;
/// 65,536 code points, the most that `max_length` may be: eight times the default.
const UPPER_BOUND: usize = 8 * MAX_LENGTH;

/// A reader of URI Templates, whose options limit the length of the text and the level.
///
/// | Option | Admits |
/// |---|---|
/// | `min_length` | a text of at least this many code points, 0 or more |
/// | `max_length` | a text of at most this many code points, 0 to 65,536, and 8,192 where it is not set |
/// | `max_level` | a template of at most this level, 1 to 4, and 4 where it is not set |
///
/// The length is judged first, before the text is parsed, and a text of a length the options
/// refuse is refused for that, whatever else is wrong with it. The level is judged once the text is
/// a template. A length is a limit on a text that is read: an expansion is written, and is not
/// limited. Options make no parser where `max_level` is outside 1 to 4, `max_length` is above
/// 65,536, or `min_length` is above `max_length`, set or by default.
///
/// Two parsers made of the same options, once resolved, are equal, and equal parsers answer every
/// text alike: an option given at its default is held as one left out.
///
/// ```
/// use ltr8_internet::{UriTemplateConstraint, UriTemplateParser, UriTemplateParserError};
///
/// static SIMPLE: UriTemplateParser = match UriTemplateParser::builder().max_level(2).build() {
///     Ok(parser) => parser,
///     Err(_) => panic!("options that admit something"),
/// };
///
/// assert!(SIMPLE.is_valid("{+path}/here"));
/// assert!(matches!(
///     SIMPLE.parse("{?q}"),
///     Err(UriTemplateParserError::Constraint { constraint: UriTemplateConstraint::MaxLevel, .. }),
/// ));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UriTemplateParser {
    min_length: Option<usize>,
    max_length: Option<usize>,
    max_level: Option<u8>,
}

/// The options of a [`UriTemplateParser`], set one at a time. A setter that is called twice keeps
/// the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[must_use]
pub struct UriTemplateParserBuilder {
    parser: UriTemplateParser,
}

impl UriTemplateParser {
    /// The parser with no option set. It is what [`UriTemplate::parse`] reads with.
    pub const ANY: Self = Self {
        min_length: None,
        max_length: None,
        max_level: None,
    };

    /// Begins a parser whose options are set one at a time.
    pub const fn builder() -> UriTemplateParserBuilder {
        UriTemplateParserBuilder { parser: Self::ANY }
    }

    /// Reads the text to a template.
    ///
    /// # Errors
    ///
    /// The text is of a length that the options refuse, or no template, or one of a level above
    /// `max_level`.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &T,
    ) -> Result<UriTemplate, UriTemplateParserError> {
        let t = text.as_ref();
        let mut counted = Names::Count(0);
        let level = self.read(t, &mut counted)?;
        let Names::Count(count) = counted else {
            unreachable!("a count is counted")
        };
        // The text is a template, so the second read finds it so, and records the names.
        let mut recorded = Names::Record(Vec::with_capacity(count));
        let _ = scan(t, &mut recorded);
        let Names::Record(names) = recorded else {
            unreachable!("a record is recorded")
        };
        // A text that is read is UTF-8: an octet of no character is refused as a character.
        let text = core::str::from_utf8(t).map_or_else(|_| Box::from(""), Box::from);
        Ok(UriTemplate {
            text,
            level,
            variables: first_uses(t, names),
        })
    }

    /// Whether the text is one that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.read(text.as_ref(), &mut Names::Count(0)).is_ok()
    }

    fn read(&self, t: &[u8], names: &mut Names) -> Result<u8, UriTemplateParserError> {
        if let Some(constraint) = self.length_violation(t) {
            let bound = match constraint {
                UriTemplateConstraint::MinLength => self.min_length,
                _ => Some(self.max_length.unwrap_or(MAX_LENGTH)),
            };
            return Err(UriTemplateParserError::Constraint { constraint, bound });
        }
        let level = scan(t, names)
            .map_err(|(reason, index)| UriTemplateParserError::Syntax { reason, index })?;
        match self.level_violation(level) {
            Some(constraint) => Err(UriTemplateParserError::Constraint {
                constraint,
                bound: None,
            }),
            None => Ok(level),
        }
    }

    /// The option that a length breaks, `min_length` first, in code points. A text of `n` octets is
    /// of `n / 4` to `n` code points, so the length settles most texts and the rest is read no
    /// further than the limit.
    fn length_violation(&self, text: &[u8]) -> Option<UriTemplateConstraint> {
        if self
            .min_length
            .is_some_and(|least| is_shorter_than_code_points_bytes(text, least))
        {
            Some(UriTemplateConstraint::MinLength)
        } else if is_longer_than_code_points_bytes(text, self.max_length.unwrap_or(MAX_LENGTH)) {
            Some(UriTemplateConstraint::MaxLength)
        } else {
            None
        }
    }

    fn level_violation(&self, level: u8) -> Option<UriTemplateConstraint> {
        if self.max_level.is_some_and(|most| level > most) {
            Some(UriTemplateConstraint::MaxLevel)
        } else {
            None
        }
    }

    /// The option that a template breaks, or none. It judges the level and not the length, which
    /// is a text's. A template that [`parse`](Self::parse) of this parser reads breaks none.
    #[must_use]
    pub fn violation(&self, template: &UriTemplate) -> Option<UriTemplateConstraint> {
        self.level_violation(template.level)
    }
}

impl UriTemplateParserBuilder {
    /// Admits a text of at least this many code points.
    pub const fn min_length(mut self, code_points: usize) -> Self {
        self.parser.min_length = Some(code_points);
        self
    }

    /// Admits a text of at most this many code points, which is 0 to 65,536.
    pub const fn max_length(mut self, code_points: usize) -> Self {
        self.parser.max_length = Some(code_points);
        self
    }

    /// Admits a template of at most this level, which is 1 to 4.
    pub const fn max_level(mut self, level: u8) -> Self {
        self.parser.max_level = Some(level);
        self
    }

    /// Makes the parser.
    ///
    /// # Errors
    ///
    /// Options make no parser in the cases that [`UriTemplateParser`] lists. The error says which,
    /// and names the first it finds, in this order: `max_length`, `min_length`, `max_level`.
    pub const fn build(self) -> Result<UriTemplateParser, BuildError> {
        let parser = self.parser;
        let max = match parser.max_length {
            Some(max) => max,
            None => MAX_LENGTH,
        };
        if max > UPPER_BOUND {
            return Err(BuildError("max_length is above 65536, the most there is"));
        }
        if let Some(min) = parser.min_length {
            if min > max {
                return Err(BuildError("min_length is above max_length"));
            }
        }
        if let Some(level) = parser.max_level {
            if level < 1 || level > 4 {
                return Err(BuildError("max_level is outside 1 to 4"));
            }
        }
        Ok(UriTemplateParser {
            min_length: match parser.min_length {
                Some(0) => None,
                other => other,
            },
            max_length: match parser.max_length {
                Some(MAX_LENGTH) => None,
                other => other,
            },
            max_level: match parser.max_level {
                Some(4) => None,
                other => other,
            },
        })
    }
}
