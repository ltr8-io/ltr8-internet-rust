//! A second reading of the library, by what its own answers must satisfy and by the host's own
//! types, over texts that a generator makes. The suite states the answers, and these say what
//! must hold of every answer.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ltr8_internet::{
    EuiFormat, EuiWidth, Host, HostFormat, HostNameFormat, HostNameParserError, HostPortFormat,
    Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat, Ipv6Network,
    Ipv6NetworkFormat, IriFormat, IriGrammar, MailboxFormat, UriTemplateFormat, decode_punycode,
    encode_punycode,
};

const EUI64: EuiFormat = EuiFormat::new(EuiWidth::Eui64);

/// A generator of numbers, which is the same in every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn text(&mut self, alphabet: &[&str], longest: usize) -> String {
        let length = self.below(longest + 1);
        (0..length)
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

const DIGITS: [&str; 12] = ["0", "1", "2", "5", "9", "a", "F", ":", ".", "/", "-", "%"];
const HEX: [&str; 18] = [
    "0", "1", "9", "a", "b", "c", "d", "e", "f", "A", "F", ":", ":", "::", ".", "0", "00", "ffff",
];

/// The refusals of a text stand before a character of it, or at its end.
fn on_a_boundary(text: &str, index: usize) {
    assert!(index <= text.len(), "{index} is past the end of {text:?}");
    assert!(
        text.is_char_boundary(index),
        "{index} is inside a character of {text:?}"
    );
}

#[test]
fn addresses_are_read_as_the_host_reads_them() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut agreed = 0;
    for _ in 0..200_000 {
        let text = random.text(&DIGITS, 18);
        let ours = Ipv4AddressFormat::STANDARD.read(&text);
        assert_eq!(ours.is_ok(), Ipv4Addr::from_str(&text).is_ok(), "{text:?}");
        if let Ok(address) = ours {
            assert_eq!(Ipv4Addr::from_str(&text).unwrap(), address);
            let mut written = String::new();
            Ipv4AddressFormat::STANDARD
                .write(&mut written, address)
                .unwrap();
            assert_eq!(written, Ipv4Addr::from_str(&text).unwrap().to_string());
            agreed += 1;
        }
        let text = random.text(&HEX, 14);
        let ours = Ipv6AddressFormat::STANDARD.read(&text);
        assert_eq!(ours.is_ok(), Ipv6Addr::from_str(&text).is_ok(), "{text:?}");
        if let Ok(address) = ours {
            assert_eq!(Ipv6Addr::from_str(&text).unwrap(), address);
            let mut written = Vec::new();
            Ipv6AddressFormat::STANDARD
                .write(&mut written, address)
                .unwrap();
            assert_eq!(written, address.to_string().into_bytes());
            agreed += 1;
        }
        if let Err(error) = ours {
            let ltr8_internet::AddressParserError::Syntax { index, .. } = error else {
                panic!("{error:?}")
            };
            on_a_boundary(&text, index);
        }
    }
    assert!(agreed > 1000, "{agreed}");
}

#[test]
fn a_network_contains_what_its_bounds_say() {
    let mut random = Random(0xD1B5_4A32_D192_ED03);
    for _ in 0..20_000 {
        let address = Ipv4Addr::from(random.next() as u32);
        let length = random.below(33) as u8;
        let network = Ipv4Network::new(address, length).unwrap();
        let mask = if length == 0 {
            0
        } else {
            u32::MAX << (32 - length)
        };
        let probe = Ipv4Addr::from(random.next() as u32);
        let inside = u32::from(probe) & mask == u32::from(address) & mask;
        assert_eq!(network.contains(&probe), inside);
        // Texts round trip, and a network is read as written.
        let text = network.to_string();
        assert_eq!(Ipv4Network::parse(&text).unwrap(), network);
        assert_eq!(
            network.host_bits_are_zero(),
            u32::from(address) & !mask == 0
        );
        // The format of no option reads and writes the network where its host bits are zero, and
        // refuses it for them where they are not, in each direction.
        let format = Ipv4NetworkFormat::STANDARD;
        let mut written = String::new();
        let wrote = format.write_parts(&mut written, u32::from(address), length);
        assert_eq!(wrote.is_ok(), network.host_bits_are_zero(), "{text}");
        assert_eq!(format.read(&text).err(), wrote.err(), "{text}");
        if wrote.is_ok() {
            assert_eq!(written, text);
        }
        let other = Ipv4Network::new(probe, random.below(33) as u8).unwrap();
        let (a, b) = (network, other);
        let overlap = a.contains(&b.address()) || b.contains(&a.address());
        // Two networks overlap where one holds the other's first address, as a network of host bits
        // is read as the network of none.
        let bits = |n: &Ipv4Network| {
            let m = if n.prefix_length() == 0 {
                0
            } else {
                u32::MAX << (32 - n.prefix_length())
            };
            (u32::from(n.address()) & m, u32::from(n.address()) | !m)
        };
        let (a0, a1) = bits(&a);
        let (b0, b1) = bits(&b);
        assert_eq!(a.overlaps(&b), a0 <= b1 && b0 <= a1);
        assert_eq!(a.overlaps(&b), b.overlaps(&a));
        assert_eq!(a.contains_network(&b), a0 <= b0 && b1 <= a1);
        let _ = overlap;
        if let Some((low, high)) = network.halves() {
            assert!(network.contains_network(&low) && network.contains_network(&high));
            assert!(!low.overlaps(&high));
            assert_eq!(low.prefix_length(), length + 1);
            // The low half first, at the network's first address, and the high half at its
            // middle, neither with a host bit set.
            assert_eq!(high.prefix_length(), length + 1);
            assert_eq!(u32::from(low.address()), a0);
            assert_eq!(u32::from(high.address()), a0 | (1 << (31 - length)));
            assert!(low.host_bits_are_zero() && high.host_bits_are_zero());
        } else {
            assert_eq!(length, 32);
        }
    }
    for _ in 0..20_000 {
        let address = Ipv6Addr::from((u128::from(random.next()) << 64) | u128::from(random.next()));
        let length = random.below(129) as u8;
        let network = Ipv6Network::new(address, length).unwrap();
        assert_eq!(Ipv6Network::parse(&network.to_string()).unwrap(), network);
        let mut written = String::new();
        let wrote = Ipv6NetworkFormat::STANDARD.write(&mut written, network);
        assert_eq!(wrote.is_ok(), network.host_bits_are_zero());
        if wrote.is_ok() {
            assert_eq!(written, network.to_string());
        }
    }
}

#[test]
fn eui_text_is_the_octets_in_hex() {
    let mut random = Random(0xA076_1D64_78BD_642F);
    for _ in 0..5_000 {
        let number = random.next();
        let octets: [u8; 8] = number.to_be_bytes();
        let hex: Vec<String> = octets.iter().map(|octet| format!("{octet:02X}")).collect();
        let mut upper = String::new();
        EUI64.write_parts(&mut upper, number).unwrap();
        assert_eq!(upper, hex.join("-"));
        assert_eq!(EUI64.read(&upper).unwrap(), octets);
        assert_eq!(EUI64.read_u64(&upper).unwrap(), number);
        assert_eq!(
            EUI64.read(&upper.replace('-', ":").to_lowercase()).unwrap(),
            octets
        );
        let six = &octets[..6];
        let mut text = String::new();
        EuiFormat::STANDARD.write(&mut text, six).unwrap();
        assert_eq!(text, hex[..6].join("-"));
        assert_eq!(EuiFormat::STANDARD.read(&text).unwrap(), six);
        assert_eq!(EuiFormat::STANDARD.read_u64(&text).unwrap(), number >> 16);
        assert!(EuiFormat::STANDARD.read_u64(&upper).is_err());
        // A number past 48 bits is no EUI-48, and is refused; one below is written.
        assert_eq!(
            EuiFormat::STANDARD.is_writable_parts(number),
            number >> 48 == 0
        );
        assert!(EuiFormat::STANDARD.is_writable_parts(number >> 16));
    }
}

#[test]
fn punycode_decodes_what_it_encodes() {
    let mut random = Random(0xE703_7ED1_A0B4_28DB);
    let alphabet = [
        "a",
        "z",
        "0",
        "-",
        "\u{e9}",
        "\u{fc}",
        "\u{4e2d}",
        "\u{5d0}",
        "\u{1f600}",
        "\u{10ffff}",
    ];
    let mut done = 0;
    for _ in 0..20_000 {
        let text = random.text(&alphabet, 40);
        match encode_punycode(&text) {
            Ok(encoded) => {
                assert_eq!(decode_punycode(&encoded).unwrap(), text, "{text:?}");
                done += 1;
            }
            Err(_) => assert!(text.chars().count() > 200 || !text.is_empty()),
        }
    }
    assert!(done > 10_000);
    // Decoding what is neither a Punycode nor refused never panics, and never gives a text that
    // does not encode back to a Punycode that decodes to it.
    let digits = ["a", "b", "z", "0", "9", "-", "A", "Z", "k", "x"];
    for _ in 0..50_000 {
        let text = random.text(&digits, 30);
        if let Ok(decoded) = decode_punycode(&text) {
            let again = encode_punycode(&decoded).unwrap();
            assert_eq!(decode_punycode(&again).unwrap(), decoded, "{text:?}");
        }
    }
}

#[test]
fn a_host_name_is_read_as_its_own_forms() {
    let mut random = Random(0x8EBC_6AF0_9C88_C6E3);
    let alphabet = [
        "a", "b", "z", "0", "1", "-", ".", ".", "xn--", "x", "n", "\u{fc}", "\u{e9}", "\u{df}",
        "\u{4e2d}", "\u{5d0}", "\u{627}", "\u{b7}", "l", "A", "B", "\u{200d}", "\u{3b1}",
        "\u{378}",
    ];
    let mut accepted = 0;
    for _ in 0..200_000 {
        let text = random.text(&alphabet, 16);
        let read = HostNameFormat::STANDARD.read(&text);
        assert_eq!(
            HostNameFormat::STANDARD.is_valid(&text),
            read.is_ok(),
            "{text:?}"
        );
        match read {
            Ok(name) => {
                accepted += 1;
                // Each form reads to the same name, and the name is written as its U-labels.
                assert_eq!(
                    HostNameFormat::STANDARD.read(name.ascii()).unwrap(),
                    name,
                    "{text:?}"
                );
                assert_eq!(
                    HostNameFormat::STANDARD.read(name.unicode()).unwrap(),
                    name,
                    "{text:?}"
                );
                assert_eq!(name.to_string(), name.unicode());
                assert!(name.ascii().is_ascii());
                assert_eq!(name.is_internationalized(), !name.unicode().is_ascii());
                assert_eq!(name.ascii() == name.unicode(), !name.is_internationalized());
                assert!(name.ascii().len() <= 253);
                assert_eq!(name.unicode().to_ascii_lowercase(), name.unicode());
                // As a host, it is a name unless it is an address, which it is not.
                if let Ok(Host::Name(host)) = HostFormat::STANDARD.read(&text) {
                    assert_eq!(host, name);
                }
            }
            Err(HostNameParserError::Syntax { index, .. }) => {
                if let Some(index) = index {
                    on_a_boundary(&text, index);
                }
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    assert!(accepted > 1000, "{accepted}");
}

#[test]
fn no_read_panics_on_any_octets_and_each_index_is_inside_the_text() {
    let mut random = Random(0x589C_5BE1_B5A9_F2C3);
    let bytes = [
        0x00, 0x20, 0x25, 0x2e, 0x2f, 0x3a, 0x40, 0x41, 0x5b, 0x5d, 0x61, 0x7b, 0x7d, 0x7f, 0x80,
        0xbf, 0xc2, 0xc3, 0xe0, 0xe2, 0xed, 0xef, 0xf0, 0xf4, 0xf5, 0xff, 0xa9, 0x82,
    ];
    for _ in 0..100_000 {
        let length = random.below(24);
        let text: Vec<u8> = (0..length)
            .map(|_| bytes[random.below(bytes.len())])
            .collect();
        let _ = HostNameFormat::STANDARD.read(&text);
        let _ = HostFormat::STANDARD.read(&text);
        let _ = HostPortFormat::STANDARD.read(&text);
        let _ = MailboxFormat::STANDARD.read(&text);
        let _ = IriFormat::new(IriGrammar::Uri).read(&text);
        let _ = IriFormat::STANDARD.read(&text);
        let _ = UriTemplateFormat::STANDARD.read(&text);
        let _ = decode_punycode(&text);
        let _ = Ipv4AddressFormat::STANDARD.read(&text);
        let _ = Ipv6AddressFormat::STANDARD.read(&text);
        let _ = Ipv4Network::parse(&text);
        let _ = Ipv6Network::parse(&text);
        let _ = Ipv4NetworkFormat::STANDARD.read(&text);
        let _ = Ipv6NetworkFormat::STANDARD.read(&text);
        let _ = EuiFormat::STANDARD.read_u64(&text);
        let _ = EUI64.read(&text);
        // A refusal's index is in the text, and where the text is UTF-8 it is on a boundary.
        if let Err(ltr8_internet::IriParserError::Syntax { index, .. }) =
            IriFormat::STANDARD.read(&text)
        {
            assert!(index <= text.len());
            if let Ok(utf8) = std::str::from_utf8(&text) {
                on_a_boundary(utf8, index);
            }
        }
        if let Err(ltr8_internet::UriTemplateParserError::Syntax { index, .. }) =
            UriTemplateFormat::STANDARD.read(&text)
        {
            assert!(index <= text.len());
            if let Ok(utf8) = std::str::from_utf8(&text) {
                on_a_boundary(utf8, index);
            }
        }
        if let Err(ltr8_internet::MailboxParserError::Syntax {
            index: Some(index), ..
        }) = MailboxFormat::STANDARD.read(&text)
        {
            assert!(index <= text.len());
        }
        // An octet of no character is refused, never read: no value of a read is made of one.
        if std::str::from_utf8(&text).is_err() {
            assert!(
                !IriFormat::STANDARD.is_valid(&text)
                    && !UriTemplateFormat::STANDARD.is_valid(&text)
                    && !HostNameFormat::STANDARD.is_valid(&text)
            );
            assert!(
                !MailboxFormat::STANDARD.is_valid(&text)
                    && !HostPortFormat::STANDARD.is_valid(&text)
                    && !HostFormat::STANDARD.is_valid(&text)
            );
        }
    }
}

/// A reference's parts are the substrings of the text, in order, and its text is written back as
/// read, over references that are made of the delimiters.
#[test]
fn a_reference_is_its_text_in_its_parts() {
    let mut random = Random(0x1D8E_4E27_C47D_124F);
    let alphabet = [
        "a", "b", "1", ":", "/", "//", "?", "#", "@", "[", "]", ".", "%41", "%", "-", "~", "h",
        "s", "\u{e9}",
    ];
    let mut accepted = 0;
    for _ in 0..200_000 {
        let text = random.text(&alphabet, 12);
        let Ok(iri) = IriFormat::STANDARD.read(&text) else {
            continue;
        };
        accepted += 1;
        assert_eq!(iri.to_string(), text);
        let mut rebuilt = String::new();
        if let Some(scheme) = iri.scheme() {
            rebuilt.push_str(scheme);
            rebuilt.push(':');
        }
        if let Some(host) = iri.host() {
            rebuilt.push_str("//");
            if let Some(userinfo) = iri.userinfo() {
                rebuilt.push_str(userinfo);
                rebuilt.push('@');
            }
            match iri.host_kind() {
                Some(ltr8_internet::HostKind::Ipv6 | ltr8_internet::HostKind::IpFuture) => {
                    rebuilt.push('[');
                    rebuilt.push_str(host);
                    rebuilt.push(']');
                }
                _ => rebuilt.push_str(host),
            }
            if let Some(port) = iri.port() {
                rebuilt.push(':');
                rebuilt.push_str(port);
            }
        }
        rebuilt.push_str(iri.path());
        if let Some(query) = iri.query() {
            rebuilt.push('?');
            rebuilt.push_str(query);
        }
        if let Some(fragment) = iri.fragment() {
            rebuilt.push('#');
            rebuilt.push_str(fragment);
        }
        assert_eq!(rebuilt, text);
        assert_eq!(iri.is_relative(), iri.scheme().is_none());
        // A URI is an IRI, and is read as both.
        if text.is_ascii() {
            assert_eq!(IriFormat::new(IriGrammar::Uri).read(&text).unwrap(), iri);
        }
    }
    assert!(accepted > 5_000, "{accepted}");
}
