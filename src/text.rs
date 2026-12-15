//! Reading a text of bytes as characters, one at a time, by RFC 3629 section 4's `UTF8-octets`.

use core::fmt;

use ltr8_unicode_units::decode_utf8;

/// The first value of a character that stands for an octet of no UTF-8 character. These values are
/// in the range of the surrogates, which no format admits, so that a check that refuses a lone
/// surrogate refuses such an octet and the same way. The octet is added to this.
pub(crate) const BAD: u32 = 0xD800;

/// Whether the value is a surrogate, or an octet of no character, which is one.
pub(crate) const fn is_surrogate(c: u32) -> bool {
    0xD800 <= c && c <= 0xDFFF
}

/// The character that starts at `at`, and the number of bytes it takes. A sequence that no UTF-8
/// character holds is read as one character, by the maximal subpart of it that Unicode section 3.9
/// replaces with one U+FFFD: its value is `BAD` and its first octet, and its size is the subpart's,
/// of one to three bytes.
///
/// `at` is inside the bytes.
pub(crate) fn decode(bytes: &[u8], at: usize) -> (u32, usize) {
    let first = bytes[at];
    if first < 0x80 {
        return (u32::from(first), 1);
    }
    // A character is of four octets at most, and a maximal subpart of three, which the fourth octet
    // after a lead shows to end. What follows the window is no part of either.
    let window = &bytes[at..bytes.len().min(at + 4)];
    match decode_utf8(window) {
        Ok(text) => first_character(text),
        Err(refused) if refused.index() > 0 => {
            // The text is UTF-8 up to the sequence refused, whose first character is the one.
            core::str::from_utf8(&window[..refused.index()])
                .map_or((BAD + u32::from(first), 1), first_character)
        }
        Err(refused) => (BAD + u32::from(first), refused.subpart_len()),
    }
}

/// The first character of a text that holds one, and its size.
fn first_character(text: &str) -> (u32, usize) {
    text.chars()
        .next()
        .map_or((0, 1), |c| (u32::from(c), c.len_utf8()))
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
    /// character of a valid run, and each invalid sequence, which `utf8_chunks` ends at the maximal
    /// subpart that Unicode section 3.9 gives, as one character of its first octet.
    fn by_std(bytes: &[u8]) -> Vec<(usize, u32)> {
        let (mut found, mut at) = (Vec::new(), 0);
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                found.push((at, c as u32));
                at += c.len_utf8();
            }
            if let Some(&first) = chunk.invalid().first() {
                found.push((at, BAD + u32::from(first)));
                at += chunk.invalid().len();
            }
        }
        found
    }

    fn agrees(bytes: &[u8]) {
        let ours: Vec<(usize, u32)> = Chars::new(bytes).collect();
        assert_eq!(ours, by_std(bytes), "{bytes:02x?}");
    }

    /// An ill-formed sequence is one character, whatever its octets: the subpart is read whole.
    #[test]
    fn an_ill_formed_sequence_is_one_character_by_its_maximal_subpart() {
        for (bytes, sizes) in [
            (&[0xE2, 0x82][..], &[2][..]),
            (&[0xF0, 0x9F, 0x98][..], &[3]),
            (&[0xF0, 0x9F, 0x98, 0x41][..], &[3, 1]),
            (&[0xE2, 0x82, 0xE2, 0x82][..], &[2, 2]),
            (&[0xBF][..], &[1]),
            (&[0xBF, 0xBF][..], &[1, 1]),
            (&[0xED, 0xA0, 0x80][..], &[1, 1, 1]),
            (&[0xC0, 0x80][..], &[1, 1]),
            (&[0xE0, 0x80][..], &[1, 1]),
            (&[0xF4, 0x90, 0x80, 0x80][..], &[1, 1, 1, 1]),
        ] {
            let found: Vec<usize> = Chars::new(bytes).map(|(at, _)| at).collect();
            let mut at = 0;
            let expected: Vec<usize> = sizes
                .iter()
                .map(|size| {
                    let here = at;
                    at += size;
                    here
                })
                .collect();
            assert_eq!(found, expected, "{bytes:02x?}");
        }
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
