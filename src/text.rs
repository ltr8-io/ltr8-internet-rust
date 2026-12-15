//! Reading a text of bytes as characters, one at a time, by RFC 3629 section 4's `UTF8-octets`.

use core::fmt;

/// The first value of a character that stands for an octet of no UTF-8 character. These values are
/// in the range of the surrogates, which no format admits, so that a check that refuses a lone
/// surrogate refuses such an octet and the same way. The octet is added to this.
pub(crate) const BAD: u32 = 0xD800;

/// Whether the value is a surrogate, or an octet of no character, which is one.
pub(crate) const fn is_surrogate(c: u32) -> bool {
    0xD800 <= c && c <= 0xDFFF
}

/// The character that starts at `at`, and the number of bytes it takes. An octet that no UTF-8
/// character holds is a character by itself of one byte, whose value is `BAD` and the octet.
///
/// `at` is inside the bytes.
pub(crate) fn decode(bytes: &[u8], at: usize) -> (u32, usize) {
    let first = bytes[at];
    if first < 0x80 {
        return (first as u32, 1);
    }
    let continuation = |offset: usize, low: u8, high: u8| -> Option<u32> {
        if at + offset < bytes.len() {
            let byte = bytes[at + offset];
            if low <= byte && byte <= high {
                return Some((byte & 0x3F) as u32);
            }
        }
        None
    };
    match first {
        0xC2..=0xDF => {
            if let Some(a) = continuation(1, 0x80, 0xBF) {
                return ((((first & 0x1F) as u32) << 6) | a, 2);
            }
        }
        0xE0..=0xEF => {
            let (low, high) = match first {
                0xE0 => (0xA0, 0xBF),
                0xED => (0x80, 0x9F),
                _ => (0x80, 0xBF),
            };
            if let Some(a) = continuation(1, low, high) {
                if let Some(b) = continuation(2, 0x80, 0xBF) {
                    return ((((first & 0x0F) as u32) << 12) | (a << 6) | b, 3);
                }
            }
        }
        0xF0..=0xF4 => {
            let (low, high) = match first {
                0xF0 => (0x90, 0xBF),
                0xF4 => (0x80, 0x8F),
                _ => (0x80, 0xBF),
            };
            if let Some(a) = continuation(1, low, high) {
                if let Some(b) = continuation(2, 0x80, 0xBF) {
                    if let Some(c) = continuation(3, 0x80, 0xBF) {
                        return (
                            (((first & 0x07) as u32) << 18) | (a << 12) | (b << 6) | c,
                            4,
                        );
                    }
                }
            }
        }
        _ => {}
    }
    (BAD + first as u32, 1)
}

/// The characters of the bytes, each with the byte it starts at.
pub(crate) struct Chars<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Chars<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
}

impl Iterator for Chars<'_> {
    type Item = (usize, u32);

    fn next(&mut self) -> Option<(usize, u32)> {
        if self.at >= self.bytes.len() {
            return None;
        }
        let (c, size) = decode(self.bytes, self.at);
        let at = self.at;
        self.at += size;
        Some((at, c))
    }
}

/// The character of a value that is no surrogate.
pub(crate) fn to_char(c: u32) -> Option<char> {
    char::from_u32(c)
}

/// The value of a hexadecimal digit of either case, or 16.
pub(crate) const fn hex_value(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 16,
    }
}

/// A small text built on the stack, so that a type that is a text can be padded as a `String` is
/// with no allocation.
pub(crate) struct Stack<const N: usize> {
    bytes: [u8; N],
    length: usize,
}

impl<const N: usize> Stack<N> {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [0; N],
            length: 0,
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        // Only `write_str` fills it, with whole strings.
        core::str::from_utf8(&self.bytes[..self.length]).unwrap_or("")
    }
}

impl<const N: usize> fmt::Write for Stack<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.length + text.len();
        if end > N {
            return Err(fmt::Error);
        }
        self.bytes[self.length..end].copy_from_slice(text.as_bytes());
        self.length = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{BAD, Chars};
    use alloc::vec::Vec;

    /// What the standard library says of the bytes, as the characters of this crate: each
    /// character of a valid run, and each octet of an invalid one by itself.
    fn by_std(mut bytes: &[u8]) -> Vec<(usize, u32)> {
        let (mut found, mut at) = (Vec::new(), 0);
        while !bytes.is_empty() {
            match core::str::from_utf8(bytes) {
                Ok(text) => {
                    for c in text.chars() {
                        found.push((at, c as u32));
                        at += c.len_utf8();
                    }
                    break;
                }
                Err(error) => {
                    let (valid, rest) = bytes.split_at(error.valid_up_to());
                    for c in core::str::from_utf8(valid).unwrap().chars() {
                        found.push((at, c as u32));
                        at += c.len_utf8();
                    }
                    // `error_len` is none where the bytes end inside a character, and then every
                    // octet that is left is one of no character.
                    let bad = error.error_len().unwrap_or(rest.len());
                    for &octet in &rest[..bad] {
                        found.push((at, BAD + u32::from(octet)));
                        at += 1;
                    }
                    bytes = &rest[bad..];
                }
            }
        }
        found
    }

    fn agrees(bytes: &[u8]) {
        let ours: Vec<(usize, u32)> = Chars::new(bytes).collect();
        // The standard library takes one invalid sequence's octets as one error, and this crate
        // as a character each, which are the same list once each is split to octets.
        assert_eq!(ours, by_std(bytes), "{bytes:02x?}");
    }

    /// Every sequence of one octet and of two, and of three, is read as the standard library
    /// reads it.
    #[test]
    fn the_decoder_reads_every_short_sequence_as_the_standard_library_does() {
        for a in 0..=255u8 {
            agrees(&[a]);
            for b in 0..=255u8 {
                agrees(&[a, b]);
            }
        }
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                for c in 0..=255u8 {
                    agrees(&[a, b, c]);
                }
            }
        }
    }

    /// A sequence of four holds each class of octet at each place: the edges of every range that
    /// RFC 3629 section 4 gives, and an octet beside each.
    #[test]
    fn the_decoder_reads_the_edges_of_four_octets_as_the_standard_library_does() {
        const EDGES: [u8; 14] = [
            0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xC2, 0xF4, 0xF5,
        ];
        for a in [
            0xE0, 0xE1, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF,
        ] {
            for b in EDGES {
                for c in EDGES {
                    for d in EDGES {
                        agrees(&[a, b, c, d]);
                        agrees(&[0x61, a, b, c, d, 0x62]);
                    }
                }
            }
        }
    }

    /// The supplementary planes and the last of each plane are read whole, one character each.
    #[test]
    fn every_character_is_read_as_itself() {
        for c in char::MIN..=char::MAX {
            let mut buffer = [0u8; 4];
            let bytes = c.encode_utf8(&mut buffer).as_bytes();
            assert_eq!(
                Chars::new(bytes).collect::<Vec<_>>(),
                [(0, c as u32)],
                "{c:?}"
            );
        }
    }
}
