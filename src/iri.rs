//! URI references (RFC 3986 Appendix A's `URI-reference`) and IRI references (RFC 3987 section
//! 2.2's `IRI-reference`). Nothing is resolved, normalised, case-folded or percent-decoded: a
//! reference is the text and where its parts stand.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::ops::Range;

use ltr8_unicode_units::{is_longer_than_code_points_bytes, is_shorter_than_code_points_bytes};

use crate::address::judged_str;
use crate::address::{scan_ipv4, scan_ipv6};
use crate::error::{BuildError, at, code_enum, count_of, length_message};
use crate::sink::Sink;
use crate::text::{decode, hex_value};

code_enum! {
    /// Why a text is refused as a reference. Under the URI grammar a character beyond ASCII is
    /// refused first, wherever it is. Then the delimiters are found, and each component is judged
    /// from the left, in this order: userinfo, host, port, path, query, fragment. Under
    /// `refuse_relative` a reference with no scheme is refused once the delimiters are found,
    /// before every component; under `refuse_fragment` one with a fragment is refused in the
    /// fragment's place, after the query and before the fragment's characters.
    IriReason, code, "reason" {
        /// Under the URI grammar, a character beyond ASCII. The index is the first.
        NonAscii = "NON_ASCII" => "a character beyond ASCII under the URI grammar",
        /// An ASCII character that its component may not hold, `%` apart. The index is that
        /// character.
        Character = "CHARACTER" => "a character that its component may not hold",
        /// A `%` not followed by two hexadecimal digits in its component. The index is the `%`.
        PercentEncoding = "PERCENT_ENCODING" => "a percent sign that no two hexadecimal digits follow",
        /// Under the IRI grammar, a character of `iprivate` outside the query. The index is that
        /// character.
        PrivateUse = "PRIVATE_USE" => "a private use character outside the query",
        /// Under the IRI grammar, a character beyond ASCII that is neither `ucschar` nor
        /// `iprivate`: a noncharacter, a lone surrogate, a control, or an octet of no character.
        /// The index is that character.
        NotUcschar = "NOT_UCSCHAR" => "a character beyond ASCII that is no ucschar",
        /// A `[` opening the host with no `]` in the authority. The index is the `[`.
        UnclosedIpLiteral = "UNCLOSED_IP_LITERAL" => "a bracket that is not closed",
        /// Other than `:` after an IP literal's `]`. The index is that character.
        AfterIpLiteral = "AFTER_IP_LITERAL" => "a character after the bracket that is no colon",
        /// An IP literal not beginning `v` or `V` that is no IPv6 address. The index is the
        /// literal's first character.
        Ipv6Address = "IPV6_ADDRESS" => "an IP literal that is no IPv6 address",
        /// An IP literal beginning `v` or `V` that is no `IPvFuture`. The index is the literal's
        /// first character.
        IpFuture = "IP_FUTURE" => "an IP literal that is no IPvFuture",
        /// A port holding other than digits. The index is the first that is not one.
        Port = "PORT" => "a port that holds a character that is no digit",
        /// No scheme or authority, and a `:` in the first path segment (RFC 3986 section 4.2). The
        /// index is the `:`.
        ColonInFirstSegment = "COLON_IN_FIRST_SEGMENT" => "a colon in the first segment of a path",
        /// Under `refuse_relative`, a reference with no scheme. The index is 0.
        MissingScheme = "MISSING_SCHEME" => "no scheme, which the refuse_relative option refuses",
        /// Under `refuse_fragment`, a fragment, an empty one among them. The index is the first
        /// `#`.
        Fragment = "FRAGMENT" => "a fragment, which the refuse_fragment option refuses",
    }
}

code_enum! {
    /// The option that a text or a reference breaks, in the order in which they are judged: the
    /// length of the text first, then the options on the reference.
    IriConstraint, name, "option" {
        /// The text is shorter than `min_length`.
        MinLength = "min_length" => "the text is shorter than min_length",
        /// The text is longer than `max_length`, which is 8,192 where it is not set.
        MaxLength = "max_length" => "the text is longer than max_length",
        /// The reference's scheme is none of `schemes`, or it has none.
        Schemes = "schemes" => "the scheme is none of the schemes",
    }
}

/// A text refused as a reference, or a text or a reference that a format's options refuse: what
/// every read and write of an [`IriFormat`] answers when it refuses.
///
/// It holds nothing of the text, so it is safe to log: a reason and an index, which length, the
/// text's count of code points and the bound, or the option and where the scheme ends. A text
/// past `max_length` or short of `min_length` is refused for its length, whatever else is wrong
/// with it, and is told from a malformed one by the variant. Every variant is `#[non_exhaustive]`,
/// and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{IriParserError, IriReason};
/// let _ = IriParserError::Syntax { reason: IriReason::Port, index: 0 };
/// ```
///
/// ```compile_fail,E0639
/// use ltr8_internet::{IriConstraint, IriParserError};
/// let _ = IriParserError::Constraint { constraint: IriConstraint::Schemes, scheme_end: None };
/// ```
///
/// ```
/// use ltr8_internet::{IriParserError, IriReason};
/// fn f(error: IriParserError) -> Option<(IriReason, usize)> {
///     match error {
///         IriParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         IriParserError::Length { .. } => None,
///         IriParserError::Constraint { .. } => None,
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{IriParserError, IriReason};
/// fn f(error: IriParserError) -> Option<(IriReason, usize)> {
///     match error {
///         IriParserError::Syntax { reason, index, .. } => Some((reason, index)),
///         IriParserError::Length { .. } => None,
///         IriParserError::Constraint { .. } => None,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IriParserError {
    /// The text is no reference of the format's grammar, or one that `refuse_relative` or
    /// `refuse_fragment` refuses.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: IriReason,
        /// Where, in bytes from the start of the text given, which stands before a character.
        index: usize,
    },
    /// The text is of a length that `min_length` or `max_length` refuses, which is judged first.
    #[non_exhaustive]
    Length {
        /// Which bound: [`IriConstraint::MinLength`] or [`IriConstraint::MaxLength`].
        constraint: IriConstraint,
        /// The text's length in code points, each ill-formed subpart of UTF-8 one. It is counted
        /// only where this error is made: a quiet read and a check count no further than the
        /// bound.
        count: u64,
        /// The bound in force, in code points: the option's figure, and nothing of the text.
        bound: u64,
    },
    /// The reference is one that `schemes` refuses.
    #[non_exhaustive]
    Constraint {
        /// Which option: [`IriConstraint::Schemes`].
        constraint: IriConstraint,
        /// Where the scheme ends, at its `:`, in bytes from the start of the text read or
        /// written; `None` where the reference has no scheme.
        scheme_end: Option<usize>,
    },
}

impl fmt::Display for IriParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::Length { constraint, .. } => length_message(f, constraint.name()),
            Self::Constraint { constraint, .. } => {
                write!(f, "the {} option refuses it", constraint.name())
            }
        }
    }
}

impl Error for IriParserError {}

/// What a reference's host is, which the text of the host alone tells.
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::HostKind;
/// fn f(kind: HostKind) -> u8 {
///     match kind {
///         HostKind::RegName => 0,
///         HostKind::Ipv4 => 1,
///         HostKind::Ipv6 => 2,
///         HostKind::IpFuture => 3,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::HostKind;
/// fn f(kind: HostKind) -> u8 {
///     match kind {
///         HostKind::RegName => 0,
///         HostKind::Ipv4 => 1,
///         HostKind::Ipv6 => 2,
///         HostKind::IpFuture => 3,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostKind {
    /// A registered name, RFC 3986's `reg-name`: any host that is no address.
    RegName,
    /// A host that matches `IPv4address`.
    Ipv4,
    /// An IPv6 address in brackets. The host is its text without them.
    Ipv6,
    /// An `IPvFuture` literal in brackets. The host is its text without them.
    IpFuture,
}

/// A place in the text, in bytes: its start and its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Span(u32, u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Parts {
    scheme: Option<Span>,
    userinfo: Option<Span>,
    host: Option<(Span, HostKind)>,
    port: Option<Span>,
    path: Span,
    query: Option<Span>,
    fragment: Option<Span>,
}

type Fault = (IriReason, usize);

fn span(start: usize, end: usize) -> Span {
    Span(start as u32, end as u32)
}

const fn is_ucschar(c: u32) -> bool {
    if (0xA0 <= c && c <= 0xD7FF) || (0xF900 <= c && c <= 0xFDCF) || (0xFDF0 <= c && c <= 0xFFEF) {
        return true;
    }
    let plane = c >> 16;
    1 <= plane && plane <= 14 && (c & 0xFFFF) <= 0xFFFD && (plane != 14 || c >= 0xE1000)
}

pub(crate) const fn is_iprivate(c: u32) -> bool {
    (0xE000 <= c && c <= 0xF8FF) || (c >= 0xF0000 && (c & 0xFFFF) <= 0xFFFD)
}

/// Whether the character is `ucschar`, or `iprivate` where the component takes it.
pub(crate) const fn is_ucs_or_private(c: u32) -> bool {
    is_ucschar(c) || is_iprivate(c)
}

pub(crate) const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

pub(crate) const fn is_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// Judges each character of `t[start..to]`: a percent-encoded octet, an ASCII character the
/// component holds, or a character beyond ASCII that the grammar admits there.
fn characters(t: &[u8], start: usize, to: usize, extra: &[u8], private: bool) -> Result<(), Fault> {
    let mut i = start;
    while i < to {
        let b = t[i];
        if b == b'%' {
            if i + 2 >= to || hex_value(t[i + 1]) > 15 || hex_value(t[i + 2]) > 15 {
                return Err((IriReason::PercentEncoding, i));
            }
            i += 3;
            continue;
        }
        if b < 0x80 {
            if !(is_unreserved(b) || is_sub_delim(b) || extra.contains(&b)) {
                return Err((IriReason::Character, i));
            }
            i += 1;
            continue;
        }
        let (c, size) = decode(t, i);
        if !(is_ucschar(c) || (private && is_iprivate(c))) {
            let reason = if is_iprivate(c) {
                IriReason::PrivateUse
            } else {
                IriReason::NotUcschar
            };
            return Err((reason, i));
        }
        i += size;
    }
    Ok(())
}

fn find(t: &[u8], what: u8, from: usize) -> Option<usize> {
    t.get(from..)?
        .iter()
        .position(|&b| b == what)
        .map(|at| from + at)
}

type Authority = (Option<Span>, (Span, HostKind), Option<Span>);

/// Judges the authority `t[start..to]`: its userinfo, host and port.
fn authority(t: &[u8], start: usize, to: usize) -> Result<Authority, Fault> {
    let mut userinfo = None;
    let mut host_from = start;
    if let Some(at) = find(t, b'@', start).filter(|&at| at < to) {
        characters(t, start, at, b":", false)?;
        userinfo = Some(span(start, at));
        host_from = at + 1;
    }
    let (host, host_to);
    if host_from < to && t[host_from] == b'[' {
        let Some(close) = find(t, b']', host_from).filter(|&close| close < to) else {
            return Err((IriReason::UnclosedIpLiteral, host_from));
        };
        let literal = &t[host_from + 1..close];
        let kind = if literal.first().is_some_and(|&b| b == b'v' || b == b'V') {
            let dot = literal.iter().position(|&b| b == b'.');
            let well_formed = dot.is_some_and(|dot| {
                dot > 1
                    && literal[1..dot].iter().all(|&b| hex_value(b) < 16)
                    && dot + 1 < literal.len()
                    && literal[dot + 1..]
                        .iter()
                        .all(|&b| is_unreserved(b) || is_sub_delim(b) || b == b':')
            });
            if !well_formed {
                return Err((IriReason::IpFuture, host_from + 1));
            }
            HostKind::IpFuture
        } else {
            if scan_ipv6(t, host_from + 1, close).is_err() {
                return Err((IriReason::Ipv6Address, host_from + 1));
            }
            HostKind::Ipv6
        };
        host = (span(host_from + 1, close), kind);
        host_to = close + 1;
        if host_to < to && t[host_to] != b':' {
            return Err((IriReason::AfterIpLiteral, host_to));
        }
    } else {
        host_to = find(t, b':', host_from)
            .filter(|&colon| colon < to)
            .unwrap_or(to);
        let mut octets = [0u8; 4];
        let kind = if scan_ipv4(t, host_from, host_to, 0, &mut octets).is_ok() {
            HostKind::Ipv4
        } else {
            characters(t, host_from, host_to, b"", false)?;
            HostKind::RegName
        };
        host = (span(host_from, host_to), kind);
    }
    let mut port = None;
    if host_to < to {
        if let Some(i) = (host_to + 1..to).find(|&i| !t[i].is_ascii_digit()) {
            return Err((IriReason::Port, i));
        }
        port = Some(span(host_to + 1, to));
    }
    Ok((userinfo, host, port))
}

/// Judges the text as a reference, by the URI grammar or the IRI grammar, refusing one of no scheme
/// where `refuse_relative` and one with a fragment where `refuse_fragment`.
fn scan(iri: bool, t: &[u8], refuse_relative: bool, refuse_fragment: bool) -> Result<Parts, Fault> {
    if !iri {
        if let Some(at) = t.iter().position(|&b| b >= 0x80) {
            return Err((IriReason::NonAscii, at));
        }
    }
    let end = t.len();
    let fragment_at = find(t, b'#', 0);
    let after_query = fragment_at.unwrap_or(end);
    let query_at = find(t, b'?', 0).filter(|&at| at < after_query);
    let hier_end = query_at.unwrap_or(after_query);
    let mut scheme_end = None;
    if hier_end > 0 && t[0].is_ascii_alphabetic() {
        let mut i = 1;
        while i < hier_end && (t[i].is_ascii_alphanumeric() || matches!(t[i], b'+' | b'-' | b'.')) {
            i += 1;
        }
        if i < hier_end && t[i] == b':' {
            scheme_end = Some(i);
        }
    }
    if refuse_relative && scheme_end.is_none() {
        return Err((IriReason::MissingScheme, 0));
    }
    let mut at = scheme_end.map_or(0, |colon| colon + 1);
    let (mut userinfo, mut host, mut port) = (None, None, None);
    if t[at..].starts_with(b"//") {
        let authority_end = find(t, b'/', at + 2)
            .filter(|&slash| slash <= hier_end)
            .unwrap_or(hier_end);
        let (found_userinfo, found_host, found_port) = authority(t, at + 2, authority_end)?;
        (userinfo, host, port) = (found_userinfo, Some(found_host), found_port);
        at = authority_end;
    }
    if scheme_end.is_none() && host.is_none() {
        let first_end = find(t, b'/', at)
            .filter(|&slash| slash < hier_end)
            .unwrap_or(hier_end);
        if let Some(colon) = find(t, b':', at).filter(|&colon| colon < first_end) {
            return Err((IriReason::ColonInFirstSegment, colon));
        }
    }
    characters(t, at, hier_end, b":@/", false)?;
    if let Some(query) = query_at {
        characters(t, query + 1, after_query, b":@/?", true)?;
    }
    if let Some(fragment) = fragment_at {
        if refuse_fragment {
            return Err((IriReason::Fragment, fragment));
        }
        characters(t, fragment + 1, end, b":@/?", false)?;
    }
    Ok(Parts {
        scheme: scheme_end.map(|colon| span(0, colon)),
        userinfo,
        host,
        port,
        path: span(at, hier_end),
        query: query_at.map(|query| span(query + 1, after_query)),
        fragment: fragment_at.map(|fragment| span(fragment + 1, end)),
    })
}

/// A URI reference or an IRI reference: the text, and where its parts stand. Nothing is resolved,
/// normalised or decoded, so the parts are the substrings the text holds, and the reference is
/// written as it was read.
///
/// Two references are equal when their texts are.
///
/// ```
/// use ltr8_internet::{HostKind, IriFormat, IriGrammar};
///
/// let iri = IriFormat::new(IriGrammar::Uri).read("ftp://ftp.is.co.za/rfc/rfc1808.txt")?;
/// assert_eq!(iri.scheme(), Some("ftp"));
/// assert_eq!(iri.host(), Some("ftp.is.co.za"));
/// assert_eq!(iri.host_kind(), Some(HostKind::RegName));
/// assert_eq!(iri.path(), "/rfc/rfc1808.txt");
/// assert!(!iri.is_relative());
/// # Ok::<(), ltr8_internet::IriParserError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Iri {
    text: Box<str>,
    parts: Parts,
}

impl Iri {
    fn part(&self, span: Span) -> &str {
        &self.text[span.0 as usize..span.1 as usize]
    }

    /// The scheme, as written, without its `:`.
    #[must_use]
    pub fn scheme(&self) -> Option<&str> {
        self.parts.scheme.map(|span| self.part(span))
    }

    /// The userinfo, as written, without its `@`.
    #[must_use]
    pub fn userinfo(&self) -> Option<&str> {
        self.parts.userinfo.map(|span| self.part(span))
    }

    /// The host as written: an IP literal's text without its brackets. It is present, perhaps
    /// empty, wherever the reference has an authority.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.parts.host.map(|(span, _)| self.part(span))
    }

    /// What the host is, present where [`host`](Self::host) is.
    #[must_use]
    pub fn host_kind(&self) -> Option<HostKind> {
        self.parts.host.map(|(_, kind)| kind)
    }

    /// The port, as written, without its `:`: digits, perhaps none.
    #[must_use]
    pub fn port(&self) -> Option<&str> {
        self.parts.port.map(|span| self.part(span))
    }

    /// The path, as written. It is always present, perhaps empty.
    #[must_use]
    pub fn path(&self) -> &str {
        self.part(self.parts.path)
    }

    /// The query, as written, without its `?`: present, perhaps empty, where the text has a `?`.
    #[must_use]
    pub fn query(&self) -> Option<&str> {
        self.parts.query.map(|span| self.part(span))
    }

    /// The fragment, as written, without its `#`.
    #[must_use]
    pub fn fragment(&self) -> Option<&str> {
        self.parts.fragment.map(|span| self.part(span))
    }

    /// Whether the reference has no scheme.
    #[must_use]
    pub fn is_relative(&self) -> bool {
        self.parts.scheme.is_none()
    }
}

impl fmt::Display for Iri {
    /// The text as it was read, padded as a `String` is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.text)
    }
}

impl AsRef<str> for Iri {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

/// The grammar a reference is read by: RFC 3987's `IRI-reference`, or RFC 3986's
/// `URI-reference`, which is ASCII throughout.
///
/// `#[non_exhaustive]`: a `match` outside the crate has an arm for what a later version adds.
///
/// ```
/// use ltr8_internet::IriGrammar;
/// fn f(grammar: IriGrammar) -> u8 {
///     match grammar {
///         IriGrammar::Iri => 0,
///         IriGrammar::Uri => 1,
///         _ => 99,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::IriGrammar;
/// fn f(grammar: IriGrammar) -> u8 {
///     match grammar {
///         IriGrammar::Iri => 0,
///         IriGrammar::Uri => 1,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum IriGrammar {
    /// RFC 3987 section 2.2's `IRI-reference`: the default.
    #[default]
    Iri,
    /// RFC 3986 Appendix A's `URI-reference`.
    Uri,
}

/// Where the parts of a reference stand in the text a read was given, in bytes, as a read hands
/// them to a value function: a range of the text for each part it has, without its delimiter, so
/// that `&text[range]` is the part as [`Iri`]'s accessor answers it. It holds nothing of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IriParts(Parts);

impl IriParts {
    fn range(span: Span) -> Range<usize> {
        span.0 as usize..span.1 as usize
    }

    /// The scheme's range, without its `:`.
    #[must_use]
    pub fn scheme(&self) -> Option<Range<usize>> {
        self.0.scheme.map(Self::range)
    }

    /// The userinfo's range, without its `@`.
    #[must_use]
    pub fn userinfo(&self) -> Option<Range<usize>> {
        self.0.userinfo.map(Self::range)
    }

    /// The host's range, an IP literal's without its brackets, where there is an authority.
    #[must_use]
    pub fn host(&self) -> Option<Range<usize>> {
        self.0.host.map(|(span, _)| Self::range(span))
    }

    /// What the host is, where there is one.
    #[must_use]
    pub fn host_kind(&self) -> Option<HostKind> {
        self.0.host.map(|(_, kind)| kind)
    }

    /// The port's range, without its `:`.
    #[must_use]
    pub fn port(&self) -> Option<Range<usize>> {
        self.0.port.map(Self::range)
    }

    /// The path's range, which is always there, perhaps empty.
    #[must_use]
    pub fn path(&self) -> Range<usize> {
        Self::range(self.0.path)
    }

    /// The query's range, without its `?`.
    #[must_use]
    pub fn query(&self) -> Option<Range<usize>> {
        self.0.query.map(Self::range)
    }

    /// The fragment's range, without its `#`.
    #[must_use]
    pub fn fragment(&self) -> Option<Range<usize>> {
        self.0.fragment.map(Self::range)
    }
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
    Option(IriConstraint, Option<usize>),
}

/// Reads and writes a URI reference or an IRI reference, under options that limit the length of
/// the text and what is admitted: one value for both directions.
///
/// | Option | Admits |
/// |---|---|
/// | `grammar` | the references of [`IriGrammar::Iri`], the default, or of [`IriGrammar::Uri`] |
/// | `min_length` | a text of at least this many code points, 0 or more |
/// | `max_length` | a text of at most this many code points, 0 to 65,536, and 8,192 where it is not set |
/// | `refuse_relative` | where `true`, a reference with a scheme alone |
/// | `schemes` | a reference whose scheme is one of the names, compared with ASCII letters folded; the list is not empty |
/// | `refuse_fragment` | where `true`, a reference with no fragment alone |
///
/// Each option is unset until it is given. The length is the code points of the text as it is
/// written, a `%C3%A9` counting six and an `é` one, each ill-formed subpart of UTF-8 counting one
/// (Unicode section 3.9), and is judged first, before the text is parsed: a text of a length the
/// options refuse is refused for that, as [`IriParserError::Length`], whatever else is wrong with
/// it. `refuse_relative` and `refuse_fragment` narrow what the grammar reads, and break no
/// constraint: each is an [`IriParserError::Syntax`] in its place in the grammar's order.
/// [`IriReason::MissingScheme`], at 0, is judged once the delimiters are found, after `NON_ASCII`
/// of the URI grammar and before every component, and [`IriReason::Fragment`], at the first `#`,
/// after every fault before the `#` and before every fault after it. `schemes` is judged once the
/// text is a reference, and is named as [`IriParserError::Constraint`]. A reference of no scheme is
/// refused by `schemes`.
///
/// Options make no format where `schemes` is empty, where `max_length` is above 65,536, or where
/// `min_length` is above `max_length`, set or by default.
///
/// A reference is its text as written, and two are equal when their texts are: nothing is
/// resolved, normalised or decoded. A write appends that text, where this format's read reads it,
/// and refuses it, as the read does, where it does not, as a reference read under another grammar
/// or wider options may be. Two formats made of the same options, once resolved, are equal, and
/// equal formats answer every text alike: an option given at its default is held as one left out,
/// and the schemes are held folded to lower case, in order and without repeats.
///
/// ```
/// use ltr8_internet::{IriConstraint, IriFormat, IriGrammar, IriParserError};
///
/// let web = IriFormat::builder()
///     .grammar(IriGrammar::Uri)
///     .schemes(&["http", "HTTPS"])
///     .max_length(65536)
///     .build()?;
///
/// assert!(web.is_valid("https://example.com/"));
/// assert!(matches!(
///     web.read("ftp://example.com/"),
///     Err(IriParserError::Constraint { constraint: IriConstraint::Schemes, .. }),
/// ));
/// # Ok::<(), ltr8_internet::BuildError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IriFormat {
    grammar: IriGrammar,
    min_length: u64,
    max_length: u64,
    refuse_relative: bool,
    schemes: Option<Box<[Box<str>]>>,
    refuse_fragment: bool,
}

/// The options of an [`IriFormat`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct IriFormatBuilder {
    grammar: Option<IriGrammar>,
    min_length: Option<u64>,
    max_length: Option<u64>,
    refuse_relative: bool,
    schemes: Option<Vec<String>>,
    refuse_fragment: bool,
}

impl IriFormat {
    /// The format with no option set: IRI references of up to 8,192 code points, relative or not.
    pub const STANDARD: Self = Self::new(IriGrammar::Iri);

    /// The format of the grammar with no other option set, which no options refuse.
    #[must_use]
    pub const fn new(grammar: IriGrammar) -> Self {
        Self {
            grammar,
            min_length: 0,
            max_length: MAX_LENGTH,
            refuse_relative: false,
            schemes: None,
            refuse_fragment: false,
        }
    }

    /// Begins a format whose options are set one at a time.
    pub const fn builder() -> IriFormatBuilder {
        IriFormatBuilder {
            grammar: None,
            min_length: None,
            max_length: None,
            refuse_relative: false,
            schemes: None,
            refuse_fragment: false,
        }
    }

    /// The grammar a reference is read by: [`IriGrammar::Iri`] where `grammar` is not set.
    #[must_use]
    pub const fn grammar(&self) -> IriGrammar {
        self.grammar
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

    /// Whether a reference with no scheme is refused: `false` where `refuse_relative` is not set.
    #[must_use]
    pub const fn refuse_relative(&self) -> bool {
        self.refuse_relative
    }

    /// The schemes admitted, as the format holds them: folded to lower case, in order and without
    /// repeats. `None` where `schemes` is not set, which admits every scheme.
    #[must_use]
    pub fn schemes(&self) -> Option<&[Box<str>]> {
        self.schemes.as_deref()
    }

    /// Whether a reference with a fragment is refused: `false` where `refuse_fragment` is not set.
    #[must_use]
    pub const fn refuse_fragment(&self) -> bool {
        self.refuse_fragment
    }

    /// Judges the text: its length in code points first, `min_length` first, then the grammar
    /// under `refuse_relative` and `refuse_fragment`, then `schemes`. A text of `n` octets is of
    /// `n / 4` to `n` code points, so the length settles most texts and the rest is read no
    /// further than the bound.
    fn judge(&self, t: &[u8]) -> Result<Parts, Judged> {
        if is_shorter_than_code_points_bytes(t, figure(self.min_length)) {
            return Err(Judged::Short);
        }
        if is_longer_than_code_points_bytes(t, figure(self.max_length)) {
            return Err(Judged::Long);
        }
        let parts = scan(
            self.grammar == IriGrammar::Iri,
            t,
            self.refuse_relative,
            self.refuse_fragment,
        )
        .map_err(Judged::Syntax)?;
        let scheme = parts
            .scheme
            .map(|Span(from, to)| &t[from as usize..to as usize]);
        match self.held(scheme) {
            Some(constraint) => Err(Judged::Option(
                constraint,
                parts.scheme.map(|Span(_, to)| to as usize),
            )),
            None => Ok(parts),
        }
    }

    /// The error of a text refused, its count made here and only here.
    fn error(&self, t: &[u8], judged: Judged) -> IriParserError {
        match judged {
            Judged::Short => IriParserError::Length {
                constraint: IriConstraint::MinLength,
                count: count_of(t),
                bound: self.min_length,
            },
            Judged::Long => IriParserError::Length {
                constraint: IriConstraint::MaxLength,
                count: count_of(t),
                bound: self.max_length,
            },
            Judged::Syntax((reason, index)) => IriParserError::Syntax { reason, index },
            Judged::Option(constraint, scheme_end) => IriParserError::Constraint {
                constraint,
                scheme_end,
            },
        }
    }

    fn checked(&self, t: &[u8]) -> Result<Parts, IriParserError> {
        self.judge(t).map_err(|judged| self.error(t, judged))
    }

    /// `schemes`, where the scheme breaks it.
    fn held(&self, scheme: Option<&[u8]>) -> Option<IriConstraint> {
        if let Some(schemes) = &self.schemes {
            let listed = scheme.is_some_and(|scheme| {
                schemes
                    .binary_search_by(|listed| {
                        listed
                            .bytes()
                            .cmp(scheme.iter().map(u8::to_ascii_lowercase))
                    })
                    .is_ok()
            });
            if !listed {
                return Some(IriConstraint::Schemes);
            }
        }
        None
    }

    /// Reads the text to a reference.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes from the start of the text given, a slice of a larger one among them.
    ///
    /// # Errors
    ///
    /// The text is of a length that the options refuse, or no reference, with the [`IriReason`]
    /// and its index, a reference that `refuse_relative` or `refuse_fragment` refuses among them,
    /// or one that `schemes` refuses.
    pub fn read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<Iri, IriParserError> {
        let t = text.as_ref();
        let parts = self.checked(t)?;
        Ok(Iri {
            text: Box::from(judged_str(t)),
            parts,
        })
    }

    /// What [`read`](Self::read) answers, or `None` where it refuses. It makes no error, and
    /// counts no further than a bound.
    #[must_use]
    pub fn try_read<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Option<Iri> {
        let t = text.as_ref();
        let parts = self.judge(t).ok()?;
        Some(Iri {
            text: Box::from(judged_str(t)),
            parts,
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
    ) -> Result<&'t str, IriParserError> {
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

    /// Reads the text and answers what the caller's function makes of the text as given and where
    /// its parts stand, [`IriParts`]. The function is called once, after the text is judged by
    /// every option, and never for a text refused.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read).
    pub fn read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, IriParts) -> V,
    ) -> Result<V, IriParserError> {
        let t = text.as_ref();
        let parts = self.checked(t)?;
        Ok(value(judged_str(t), IriParts(parts)))
    }

    /// What [`read_value`](Self::read_value) answers, or `None` where it refuses. It calls the
    /// function only for a text it reads.
    pub fn try_read_value<'t, V, T: AsRef<[u8]> + ?Sized>(
        &self,
        text: &'t T,
        value: impl FnOnce(&'t str, IriParts) -> V,
    ) -> Option<V> {
        let t = text.as_ref();
        let parts = self.judge(t).ok()?;
        Some(value(judged_str(t), IriParts(parts)))
    }

    /// Whether [`read`](Self::read) reads the text. It makes no error and allocates nothing.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.judge(text.as_ref()).is_ok()
    }

    /// Appends the reference's text, which the format's [`read`](Self::read) gives back as an
    /// equal reference, where the read reads it.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the reference's text, which a reference read under another
    /// grammar or wider options may give. Nothing is appended.
    pub fn write<S: Sink>(&self, sink: &mut S, reference: &Iri) -> Result<(), IriParserError> {
        self.write_str(sink, &reference.text)
    }

    /// Appends the text as it is, where [`read_str`](Self::read_str) reads it, so that a text read
    /// and written goes both ways unchanged under every option. A reference's parts are its text.
    ///
    /// # Errors
    ///
    /// Those of [`read`](Self::read) of the text. Nothing is appended.
    pub fn write_str<S: Sink>(&self, sink: &mut S, text: &str) -> Result<(), IriParserError> {
        self.checked(text.as_bytes())?;
        sink.append(text);
        Ok(())
    }

    /// Whether [`write`](Self::write) writes the reference. It spells nothing.
    #[must_use]
    pub fn is_writable(&self, reference: &Iri) -> bool {
        self.is_valid(&*reference.text)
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

impl Default for IriFormat {
    /// [`IriFormat::STANDARD`].
    fn default() -> Self {
        Self::STANDARD
    }
}

impl IriFormatBuilder {
    /// Reads references of this grammar: [`IriGrammar::Iri`] until it is given.
    pub const fn grammar(mut self, grammar: IriGrammar) -> Self {
        self.grammar = Some(grammar);
        self
    }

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

    /// Where `true`, refuses a reference with no scheme, reading a reference with a scheme alone.
    /// Where `false`, or not set, reads a relative reference too.
    pub const fn refuse_relative(mut self, refuse: bool) -> Self {
        self.refuse_relative = refuse;
        self
    }

    /// Admits a reference whose scheme is one of these names, compared with ASCII letters folded.
    pub fn schemes(mut self, names: &[&str]) -> Self {
        self.schemes = Some(names.iter().map(|&name| String::from(name)).collect());
        self
    }

    /// Where `true`, refuses a reference with a fragment, an empty one among them. Where `false`,
    /// or not set, reads one with a fragment too.
    pub const fn refuse_fragment(mut self, refuse: bool) -> Self {
        self.refuse_fragment = refuse;
        self
    }

    /// Makes the format.
    ///
    /// # Errors
    ///
    /// Options make no format in the cases that [`IriFormat`] lists. The error says which, and
    /// names the first it finds, in this order: `max_length`, `min_length`, `schemes`.
    pub fn build(self) -> Result<IriFormat, BuildError> {
        let max = self.max_length.unwrap_or(MAX_LENGTH);
        if max > UPPER_BOUND {
            return Err(BuildError("max_length is above 65536, the most there is"));
        }
        let min = self.min_length.unwrap_or(0);
        if min > max {
            return Err(BuildError("min_length is above max_length"));
        }
        if self.schemes.as_ref().is_some_and(Vec::is_empty) {
            return Err(BuildError("schemes is empty, which admits no reference"));
        }
        let schemes = self.schemes.map(|names| {
            let mut folded: Vec<Box<str>> = names
                .iter()
                .map(|name| Box::from(name.to_ascii_lowercase()))
                .collect();
            folded.sort();
            folded.dedup();
            folded.into_boxed_slice()
        });
        Ok(IriFormat {
            grammar: self.grammar.unwrap_or_default(),
            min_length: min,
            max_length: max,
            refuse_relative: self.refuse_relative,
            schemes,
            refuse_fragment: self.refuse_fragment,
        })
    }
}
