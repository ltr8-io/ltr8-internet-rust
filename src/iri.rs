//! URI references (RFC 3986 Appendix A's `URI-reference`) and IRI references (RFC 3987 section
//! 2.2's `IRI-reference`). Nothing is resolved, normalised, case-folded or percent-decoded: a
//! reference is the text and where its parts stand.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use ltr8_unicode_units::{is_longer_than_code_points_bytes, is_shorter_than_code_points_bytes};

use crate::address::{scan_ipv4, scan_ipv6};
use crate::error::{BuildError, code_enum, refusal_error};
use crate::text::{decode, hex_value};

code_enum! {
    /// Why a text is refused as a reference. Under the URI grammar a character beyond ASCII is
    /// refused first, wherever it is. Then the delimiters are found, and each component is judged
    /// from the left, in this order: userinfo, host, port, path, query, fragment.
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
        /// The reference has no scheme, which `allow_relative` set to `false` refuses.
        AllowRelative = "allow_relative" => "the reference has no scheme",
        /// The reference's scheme is none of `schemes`, or it has none.
        Schemes = "schemes" => "the scheme is none of the schemes",
        /// The reference has a fragment, which `allow_fragment` set to `false` refuses.
        AllowFragment = "allow_fragment" => "the reference has a fragment",
    }
}

refusal_error! {
    /// A text refused as a reference, or a text or a reference that a parser's options refuse.
    ///
    /// A refusal holds nothing of the text, so it is safe to log. A text past `max_length` or short
    /// of `min_length` is refused as a constraint, whatever else is wrong with it, and is told from
    /// a malformed one by the variant. Both variants are `#[non_exhaustive]`:
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{IriParserError, IriReason};
    /// let _ = IriParserError::Syntax { reason: IriReason::Port, index: 0 };
    /// ```
    ///
    /// ```compile_fail,E0639
    /// use ltr8_internet::{IriConstraint, IriParserError};
    /// let _ = IriParserError::Constraint { constraint: IriConstraint::Schemes };
    /// ```
    ///
    /// ```
    /// use ltr8_internet::{IriParserError, IriReason};
    /// fn f(error: IriParserError) -> Option<(IriReason, usize)> {
    ///     match error {
    ///         IriParserError::Syntax { reason, index, .. } => Some((reason, index)),
    ///         _ => None,
    ///     }
    /// }
    /// ```
    IriParserError, IriReason, IriConstraint, usize,
    "The text is no reference.",
    "The text is of a length that the options refuse, or a reference that they refuse."
}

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

/// Judges the text as a reference, by the URI grammar or the IRI grammar.
fn scan(iri: bool, t: &[u8]) -> Result<Parts, Fault> {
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
/// use ltr8_internet::{HostKind, Iri};
///
/// let iri = Iri::parse_uri("ftp://ftp.is.co.za/rfc/rfc1808.txt")?;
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
    /// Reads a URI reference, RFC 3986's `URI-reference`, with no option: a text of at most 8,192
    /// code points, relative or not.
    ///
    /// A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an
    /// index counts bytes. A range of a larger text is read from a slice of it, and an index counts
    /// from the slice's start.
    ///
    /// # Errors
    ///
    /// The text is no URI reference, with the [`IriReason`] and its index, or it is longer than
    /// 8,192 code points.
    pub fn parse_uri<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, IriParserError> {
        IriParser::URI.parse(text)
    }

    /// Reads an IRI reference, RFC 3987 section 2.2's `IRI-reference`, with no option: a text of at
    /// most 8,192 code points, relative or not.
    ///
    /// # Errors
    ///
    /// The text is no IRI reference, with the [`IriReason`] and its index, or it is longer than
    /// 8,192 code points.
    pub fn parse_iri<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Self, IriParserError> {
        IriParser::IRI.parse(text)
    }

    /// Whether the text is a URI reference that [`parse_uri`](Self::parse_uri) reads.
    #[must_use]
    pub fn is_uri<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
        IriParser::URI.is_valid(text)
    }

    /// Whether the text is an IRI reference that [`parse_iri`](Self::parse_iri) reads.
    #[must_use]
    pub fn is_iri<T: AsRef<[u8]> + ?Sized>(text: &T) -> bool {
        IriParser::IRI.is_valid(text)
    }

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

/// The grammar a reference is read by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Grammar {
    Uri,
    Iri,
}

/// 8,192 code points, the longest text that a read admits where no option says otherwise.
const MAX_LENGTH: usize = 8192;
/// 65,536 code points, the most that `max_length` may be: eight times the default.
const UPPER_BOUND: usize = 8 * MAX_LENGTH;

/// A reader of URI references or of IRI references, whose options limit the length of the text and
/// what is admitted.
///
/// | Option | Admits |
/// |---|---|
/// | `min_length` | a text of at least this many code points, 0 or more |
/// | `max_length` | a text of at most this many code points, 0 to 65,536, and 8,192 where it is not set |
/// | `allow_relative` | where `false`, a reference with a scheme |
/// | `schemes` | a reference whose scheme is one of the names, compared with ASCII letters folded; the list is not empty |
/// | `allow_fragment` | where `false`, a reference with no fragment |
///
/// Each option is unset until it is given. The length is the code points of the text as it is
/// written, a `%C3%A9` counting six and an `é` one, each ill-formed subpart of UTF-8 counting one
/// (Unicode section 3.9), and is judged first, before the text is parsed: a text of a length
/// the options refuse is refused for that, whatever else is wrong with it. The options on the
/// reference are judged once the text is one, in the order of the table, and the first that is
/// broken is named. A reference of no scheme is refused by `schemes`.
///
/// Options make no parser where `schemes` is empty, where `max_length` is above 65,536, or where
/// `min_length` is above `max_length`, set or by default.
///
/// Two parsers made of the same options, once resolved, are equal, and equal parsers answer every
/// text alike: an option given at its default is held as one left out, and the schemes are held
/// folded to lower case, in order and without repeats.
///
/// ```
/// use ltr8_internet::{IriConstraint, IriParserError, IriParser};
///
/// let web = IriParser::uri_builder().schemes(&["http", "HTTPS"]).max_length(65536).build()?;
///
/// assert!(web.is_valid("https://example.com/"));
/// assert!(matches!(
///     web.parse("ftp://example.com/"),
///     Err(IriParserError::Constraint { constraint: IriConstraint::Schemes, .. }),
/// ));
/// # Ok::<(), ltr8_internet::BuildError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IriParser {
    grammar: Grammar,
    min_length: Option<usize>,
    max_length: Option<usize>,
    allow_relative: Option<bool>,
    schemes: Option<Box<[Box<str>]>>,
    allow_fragment: Option<bool>,
}

/// The options of an [`IriParser`], set one at a time. A setter that is called twice keeps the
/// second.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct IriParserBuilder {
    grammar: Grammar,
    min_length: Option<usize>,
    max_length: Option<usize>,
    allow_relative: Option<bool>,
    schemes: Option<Vec<String>>,
    allow_fragment: Option<bool>,
}

impl IriParser {
    /// The parser of URI references with no option set. It is what [`Iri::parse_uri`] reads with.
    pub const URI: Self = Self::none(Grammar::Uri);

    /// The parser of IRI references with no option set. It is what [`Iri::parse_iri`] reads with.
    pub const IRI: Self = Self::none(Grammar::Iri);

    const fn none(grammar: Grammar) -> Self {
        Self {
            grammar,
            min_length: None,
            max_length: None,
            allow_relative: None,
            schemes: None,
            allow_fragment: None,
        }
    }

    /// Begins a parser of URI references whose options are set one at a time.
    pub const fn uri_builder() -> IriParserBuilder {
        IriParserBuilder::of(Grammar::Uri)
    }

    /// Begins a parser of IRI references whose options are set one at a time.
    pub const fn iri_builder() -> IriParserBuilder {
        IriParserBuilder::of(Grammar::Iri)
    }

    /// Reads the text to a reference.
    ///
    /// # Errors
    ///
    /// The text is of a length that the options refuse, or no reference, or one that the options
    /// refuse.
    pub fn parse<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> Result<Iri, IriParserError> {
        let t = text.as_ref();
        let parts = self.read(t)?;
        // A text that is read is UTF-8: an octet of no character is refused as a character.
        let text = core::str::from_utf8(t).map_or_else(|_| Box::from(""), Box::from);
        Ok(Iri { text, parts })
    }

    /// Whether the text is one that [`parse`](Self::parse) reads.
    #[must_use]
    pub fn is_valid<T: AsRef<[u8]> + ?Sized>(&self, text: &T) -> bool {
        self.read(text.as_ref()).is_ok()
    }

    fn read(&self, t: &[u8]) -> Result<Parts, IriParserError> {
        if let Some(constraint) = self.length_violation(t) {
            let bound = match constraint {
                IriConstraint::MinLength => self.min_length,
                _ => Some(self.max_length.unwrap_or(MAX_LENGTH)),
            };
            return Err(IriParserError::Constraint { constraint, bound });
        }
        let parts = scan(self.grammar == Grammar::Iri, t)
            .map_err(|(reason, index)| IriParserError::Syntax { reason, index })?;
        let scheme = parts
            .scheme
            .map(|Span(from, to)| &t[from as usize..to as usize]);
        match self.judge(scheme, parts.fragment.is_some()) {
            Some(constraint) => Err(IriParserError::Constraint {
                constraint,
                bound: None,
            }),
            None => Ok(parts),
        }
    }

    /// The option that a length breaks, `min_length` first, in code points. A text of `n` octets is
    /// of `n / 4` to `n` code points, so the length settles most texts and the rest is read no
    /// further than the limit.
    fn length_violation(&self, text: &[u8]) -> Option<IriConstraint> {
        if self
            .min_length
            .is_some_and(|least| is_shorter_than_code_points_bytes(text, least))
        {
            Some(IriConstraint::MinLength)
        } else if is_longer_than_code_points_bytes(text, self.max_length.unwrap_or(MAX_LENGTH)) {
            Some(IriConstraint::MaxLength)
        } else {
            None
        }
    }

    /// The first of `allow_relative`, `schemes` and `allow_fragment` that the parts break.
    fn judge(&self, scheme: Option<&[u8]>, fragment: bool) -> Option<IriConstraint> {
        if self.allow_relative == Some(false) && scheme.is_none() {
            return Some(IriConstraint::AllowRelative);
        }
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
        if self.allow_fragment == Some(false) && fragment {
            return Some(IriConstraint::AllowFragment);
        }
        None
    }

    /// The option that a reference breaks, or none. It judges the three options on a reference and
    /// not the length, which is a text's. A reference that [`parse`](Self::parse) of this parser
    /// reads breaks none.
    #[must_use]
    pub fn violation(&self, reference: &Iri) -> Option<IriConstraint> {
        self.judge(
            reference.scheme().map(str::as_bytes),
            reference.fragment().is_some(),
        )
    }
}

impl IriParserBuilder {
    const fn of(grammar: Grammar) -> Self {
        Self {
            grammar,
            min_length: None,
            max_length: None,
            allow_relative: None,
            schemes: None,
            allow_fragment: None,
        }
    }

    /// Admits a text of at least this many code points.
    pub const fn min_length(mut self, code_points: usize) -> Self {
        self.min_length = Some(code_points);
        self
    }

    /// Admits a text of at most this many code points, which is 0 to 65,536.
    pub const fn max_length(mut self, code_points: usize) -> Self {
        self.max_length = Some(code_points);
        self
    }

    /// Where `false`, admits only a relative reference, which has no scheme. Where `true`, or not
    /// set, admits a reference with a scheme too.
    pub const fn allow_relative(mut self, allow: bool) -> Self {
        self.allow_relative = Some(allow);
        self
    }

    /// Admits a reference whose scheme is one of these names, compared with ASCII letters folded.
    pub fn schemes(mut self, names: &[&str]) -> Self {
        self.schemes = Some(names.iter().map(|&name| String::from(name)).collect());
        self
    }

    /// Where `false`, admits only a reference with no fragment. Where `true`, or not set, admits
    /// one with a fragment too.
    pub const fn allow_fragment(mut self, allow: bool) -> Self {
        self.allow_fragment = Some(allow);
        self
    }

    /// Makes the parser.
    ///
    /// # Errors
    ///
    /// Options make no parser in the cases that [`IriParser`] lists. The error says which, and
    /// names the first it finds, in this order: `max_length`, `min_length`, `schemes`.
    pub fn build(self) -> Result<IriParser, BuildError> {
        let max = self.max_length.unwrap_or(MAX_LENGTH);
        if max > UPPER_BOUND {
            return Err(BuildError("max_length is above 65536, the most there is"));
        }
        if self.min_length.is_some_and(|least| least > max) {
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
        Ok(IriParser {
            grammar: self.grammar,
            min_length: self.min_length.filter(|&least| least != 0),
            max_length: self.max_length.filter(|&most| most != MAX_LENGTH),
            allow_relative: self.allow_relative.filter(|&allow| !allow),
            schemes,
            allow_fragment: self.allow_fragment.filter(|&allow| !allow),
        })
    }
}
