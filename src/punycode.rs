//! Punycode, RFC 3492, with IDNA's parameters (section 5): the text an A-label carries after its
//! `xn--`. The integers are held to 2^31 - 1, the library's own choice of section 6.4's maxint, and
//! the text to 256 code points, read and written, where RFC 3492 sets none.

use alloc::string::String;
use core::error::Error;
use core::fmt;

use ltr8_unicode_units::is_longer_than_code_points_bytes;

use crate::error::{at, code_enum};
use crate::text::is_surrogate;

code_enum! {
    /// Why a text is refused as Punycode, or written as none.
    PunycodeReason, code, "reason" {
        /// A character beyond ASCII before the last `-`. The index is that character.
        NotBasic = "NOT_BASIC" => "a character beyond ASCII before the last hyphen",
        /// After the last `-`, or anywhere with none, a character that is no base-36 digit. The
        /// index is that character.
        Digit = "DIGIT" => "a character that is no base-36 digit",
        /// The text ends inside an integer. The index is the text's length.
        Truncated = "TRUNCATED" => "the text ends inside an integer",
        /// An integer, or the code point it gives, passes 2^31 - 1. The index is the integer's
        /// first digit.
        Overflow = "OVERFLOW" => "an integer that passes 2^31 - 1",
        /// The code point an integer gives is beyond U+10FFFF or a surrogate. The index is the
        /// integer's first digit.
        CodePoint = "CODE_POINT" => "a code point that is beyond U+10FFFF or a surrogate",
    }
}

code_enum! {
    /// The limit that Punycode, read or written, passes: a bound that no option moves.
    PunycodeLimit, code, "limit" {
        /// More than 256 code points: of Punycode read, which the index 0 names, or of Punycode
        /// that the text would be written as, which has no index. The bound is 256.
        TooLong = "TOO_LONG" => "more than 256 code points of Punycode",
    }
}

/// A text refused as Punycode, or that has none within 256 code points.
///
/// Both variants are `#[non_exhaustive]`, and a program cannot make one:
///
/// ```compile_fail,E0639
/// use ltr8_internet::{PunycodeError, PunycodeReason};
/// let _ = PunycodeError::Syntax { reason: PunycodeReason::Digit, index: None };
/// ```
///
/// ```compile_fail,E0639
/// use ltr8_internet::{PunycodeError, PunycodeLimit};
/// let _ = PunycodeError::Limit { limit: PunycodeLimit::TooLong, bound: 256, index: None };
/// ```
///
/// ```
/// use ltr8_internet::{PunycodeError, PunycodeReason};
/// fn f(error: PunycodeError) -> Option<(PunycodeReason, Option<usize>)> {
///     match error {
///         PunycodeError::Syntax { reason, index, .. } => Some((reason, index)),
///         _ => None,
///     }
/// }
/// ```
///
/// ```compile_fail,E0004
/// use ltr8_internet::{PunycodeError, PunycodeReason};
/// fn f(error: PunycodeError) -> (PunycodeReason, Option<usize>) {
///     match error {
///         PunycodeError::Syntax { reason, index, .. } => (reason, index),
///         PunycodeError::Limit { index, .. } => (PunycodeReason::Digit, index),
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PunycodeError {
    /// The text is no Punycode.
    #[non_exhaustive]
    Syntax {
        /// What is wrong.
        reason: PunycodeReason,
        /// Where, in bytes from the start of what was read.
        index: Option<usize>,
    },
    /// The text, read, or the Punycode it would be written as, passes 256 code points.
    #[non_exhaustive]
    Limit {
        /// Which limit.
        limit: PunycodeLimit,
        /// The figure of the limit: 256.
        bound: i64,
        /// Where, in bytes from the start of what was read: 0. A text too long to be written has
        /// none.
        index: Option<usize>,
    },
}

impl fmt::Display for PunycodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { reason, index } => {
                write!(f, "{reason}")?;
                at(f, *index)
            }
            Self::Limit { limit, index, .. } => {
                write!(f, "{limit}")?;
                at(f, *index)
            }
        }
    }
}

impl Error for PunycodeError {}

const BASE: u64 = 36;
const T_MIN: u64 = 1;
const T_MAX: u64 = 26;
const SKEW: u64 = 38;
const DAMP: u64 = 700;
const INITIAL_BIAS: u64 = 72;
const INITIAL_N: u64 = 128;
const MAX_INT: u64 = (1 << 31) - 1;
/// The most octets of Punycode, read or written.
pub(crate) const LONGEST: usize = 256;

/// What the decoder refuses: the text is no Punycode, or what it decodes to has no room.
pub(crate) enum Fault {
    Syntax(PunycodeReason, usize),
    TooLong,
}

/// The code points of a label, on the stack: a label is short, and a text of Punycode is held to
/// 256 octets.
pub(crate) struct Label<const N: usize> {
    pub(crate) chars: [u32; N],
    pub(crate) length: usize,
}

impl<const N: usize> Label<N> {
    pub(crate) const fn new() -> Self {
        Self {
            chars: [0; N],
            length: 0,
        }
    }

    pub(crate) fn as_slice(&self) -> &[u32] {
        &self.chars[..self.length]
    }

    /// Adds a code point at the end, if there is room.
    pub(crate) fn push(&mut self, c: u32) -> bool {
        if self.length == N {
            return false;
        }
        self.chars[self.length] = c;
        self.length += 1;
        true
    }

    fn insert(&mut self, at: usize, c: u32) -> bool {
        if self.length == N {
            return false;
        }
        self.chars.copy_within(at..self.length, at + 1);
        self.chars[at] = c;
        self.length += 1;
        true
    }
}

fn adapt(delta: u64, points: u64, first: bool) -> u64 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

const fn digit_value(c: u8) -> Option<u64> {
    match c {
        b'a'..=b'z' => Some((c - b'a') as u64),
        b'A'..=b'Z' => Some((c - b'A') as u64),
        b'0'..=b'9' => Some((c - b'0') as u64 + 26),
        _ => None,
    }
}

fn threshold(k: u64, bias: u64) -> u64 {
    if k <= bias {
        T_MIN
    } else {
        (k - bias).min(T_MAX)
    }
}

/// Section 6.2, failing at the first code point that breaks it. The text is at most as long as
/// the label has room for, which every caller makes so.
pub(crate) fn decode<const N: usize>(t: &[u8], output: &mut Label<N>) -> Result<(), Fault> {
    // The basic code points stand before the last delimiter, which is consumed only where there
    // are any (section 6.2).
    let basic = t.iter().rposition(|&c| c == b'-').unwrap_or(0);
    for (at, &c) in t[..basic].iter().enumerate() {
        if c >= 0x80 {
            return Err(Fault::Syntax(PunycodeReason::NotBasic, at));
        }
        output.push(u32::from(c));
    }
    let mut pos = if basic > 0 { basic + 1 } else { 0 };
    let (mut n, mut i, mut bias) = (INITIAL_N, 0u64, INITIAL_BIAS);
    while pos < t.len() {
        let (start, old) = (pos, i);
        let (mut w, mut k) = (1u64, BASE);
        loop {
            if pos >= t.len() {
                return Err(Fault::Syntax(PunycodeReason::Truncated, t.len()));
            }
            let Some(digit) = digit_value(t[pos]) else {
                return Err(Fault::Syntax(PunycodeReason::Digit, pos));
            };
            pos += 1;
            if i + digit * w > MAX_INT {
                return Err(Fault::Syntax(PunycodeReason::Overflow, start));
            }
            i += digit * w;
            let limit = threshold(k, bias);
            if digit < limit {
                break;
            }
            if w * (BASE - limit) > MAX_INT {
                return Err(Fault::Syntax(PunycodeReason::Overflow, start));
            }
            w *= BASE - limit;
            k += BASE;
        }
        let points = output.length as u64 + 1;
        bias = adapt(i - old, points, old == 0);
        if n + i / points > MAX_INT {
            return Err(Fault::Syntax(PunycodeReason::Overflow, start));
        }
        n += i / points;
        i %= points;
        if n > 0x10_FFFF || is_surrogate(n as u32) {
            return Err(Fault::Syntax(PunycodeReason::CodePoint, start));
        }
        if !output.insert(i as usize, n as u32) {
            return Err(Fault::TooLong);
        }
        i += 1;
    }
    Ok(())
}

fn digit(d: u64) -> u8 {
    if d < 26 {
        b'a' + d as u8
    } else {
        b'0' + (d - 26) as u8
    }
}

/// Section 6.3, with the digits in lower case and the basic code points as given, into `out`.
/// `None` where the Punycode is more than `out` holds.
pub(crate) fn encode(cps: &[u32], out: &mut [u8]) -> Option<usize> {
    let mut length = 0;
    let mut put = |byte: u8, length: &mut usize| -> bool {
        if *length == out.len() {
            return false;
        }
        out[*length] = byte;
        *length += 1;
        true
    };
    let mut handled = 0;
    for &c in cps {
        if c < 0x80 {
            if !put(c as u8, &mut length) {
                return None;
            }
            handled += 1;
        }
    }
    let basic = handled;
    if basic > 0 && !put(b'-', &mut length) {
        return None;
    }
    let (mut n, mut delta, mut bias) = (INITIAL_N, 0u64, INITIAL_BIAS);
    while handled < cps.len() {
        let next = cps.iter().filter(|&&c| u64::from(c) >= n).min().copied()?;
        let m = u64::from(next);
        delta += (m - n) * (handled as u64 + 1);
        n = m;
        for &c in cps {
            let c = u64::from(c);
            if c < n {
                delta += 1;
            }
            if c == n {
                let (mut q, mut k) = (delta, BASE);
                loop {
                    let limit = threshold(k, bias);
                    if q < limit {
                        break;
                    }
                    if !put(digit(limit + (q - limit) % (BASE - limit)), &mut length) {
                        return None;
                    }
                    q = (q - limit) / (BASE - limit);
                    k += BASE;
                }
                if !put(digit(q), &mut length) {
                    return None;
                }
                bias = adapt(delta, handled as u64 + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Some(length)
}

fn refusal(reason: PunycodeReason, index: Option<usize>) -> PunycodeError {
    PunycodeError::Syntax { reason, index }
}

fn too_long(index: Option<usize>) -> PunycodeError {
    PunycodeError::Limit {
        limit: PunycodeLimit::TooLong,
        bound: LONGEST as i64,
        index,
    }
}

/// Reads the Punycode of a label, the text after its `xn--`, to the text it stands for.
///
/// The basic code points before the last `-` are copied, and what follows is integers of base-36
/// digits of either case, each inserting one code point. Nothing is judged of the text decoded: it
/// is RFC 3492's alone, and IDNA2008's checks are a host name's.
///
/// A text is anything that gives its bytes, and an index counts bytes. Text of more than 256 code
/// points is refused, each ill-formed subpart of UTF-8 counting one, before the rest of it is
/// read.
///
/// # Errors
///
/// The text is no Punycode, with the [`PunycodeReason`] and the index of the first fault, or it is
/// of more than 256 code points, a [`PunycodeLimit`].
///
/// ```
/// use ltr8_internet::decode_punycode;
///
/// assert_eq!(decode_punycode("tda")?, "\u{fc}");
/// assert!(decode_punycode("-").is_err());
/// # Ok::<(), ltr8_internet::PunycodeError>(())
/// ```
pub fn decode_punycode<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<String, PunycodeError> {
    let t = text.as_ref();
    if is_longer_than_code_points_bytes(t, LONGEST) {
        return Err(too_long(Some(0)));
    }
    let mut label = Label::<LONGEST>::new();
    decode(t, &mut label).map_err(|fault| match fault {
        Fault::Syntax(reason, index) => refusal(reason, Some(index)),
        Fault::TooLong => too_long(Some(0)),
    })?;
    // Every value is a character: a surrogate and a value beyond U+10FFFF are refused above.
    let size: usize = label
        .as_slice()
        .iter()
        .filter_map(|&c| char::from_u32(c))
        .map(char::len_utf8)
        .sum();
    let mut decoded = String::with_capacity(size);
    decoded.extend(label.as_slice().iter().filter_map(|&c| char::from_u32(c)));
    Ok(decoded)
}

/// Writes a text as Punycode, by section 6.3: the basic code points as given, then `-` where there
/// are any, then the digits in lower case. It is what an A-label carries after `xn--`.
///
/// # Errors
///
/// The text is of more than 256 code points, or its Punycode is of more than 256 octets:
/// [`PunycodeLimit::TooLong`], with no index. A text of more than 256 code points is refused
/// before any of it is encoded.
///
/// ```
/// use ltr8_internet::encode_punycode;
///
/// assert_eq!(encode_punycode("\u{fc}")?, "tda");
/// # Ok::<(), ltr8_internet::PunycodeError>(())
/// ```
pub fn encode_punycode(text: &str) -> Result<String, PunycodeError> {
    let too_long = too_long(None);
    if text.chars().nth(LONGEST).is_some() {
        return Err(too_long);
    }
    let mut label = Label::<LONGEST>::new();
    for c in text.chars() {
        label.push(u32::from(c));
    }
    let mut out = [0u8; LONGEST];
    let length = encode(label.as_slice(), &mut out).ok_or(too_long)?;
    // Only ASCII is written.
    Ok(core::str::from_utf8(&out[..length]).map_or_else(|_| String::new(), String::from))
}
