//! The formats: each read of a text, of octets and of a slice, their quiet forms and their checks,
//! the write rule, a refused write, and what a format holds. The address, network and EUI formats
//! come first, then the host name, host, host and port, mailbox, reference and template formats.

use std::net::{Ipv4Addr, Ipv6Addr};

use ltr8_internet::{
    AddressConstraint, AddressParserError, AddressReason, EuiError, EuiFormat, EuiReason, EuiWidth,
    Host, HostError, HostFormat, HostName, HostNameFormat, HostNameParserError, HostNameReason,
    HostParts, HostPort, HostPortFormat, HostPortParserError, HostPortReason, HostReason,
    Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat, Ipv6Network,
    Ipv6NetworkFormat, Iri, IriConstraint, IriFormat, IriGrammar, IriParserError, IriParts,
    Mailbox, MailboxConstraint, MailboxFormat, MailboxParserError, MailboxReason,
    NetworkParserError, UnwritableReason, UriTemplate, UriTemplateConstraint, UriTemplateFormat,
    UriTemplateParserError,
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
        (0..self.below(longest + 1))
            .map(|_| alphabet[self.below(alphabet.len())])
            .collect()
    }
}

const PIECES: [&str; 22] = [
    "0", "1", "9", "a", "F", "e", "00", "ff", "255", "192", ".", ".", ":", ":", "::", "-", "/",
    "/8", "/24", "/64", "%", "\u{e9}",
];

fn v4(text: &str) -> Ipv4Network {
    Ipv4Network::parse(text).unwrap()
}

fn v6(text: &str) -> Ipv6Network {
    Ipv6Network::parse(text).unwrap()
}

/// Each read of a text, of its octets and of a slice of a larger text answers alike, and an index
/// counts from the start of what is given.
#[test]
fn every_read_of_a_text_octets_and_a_slice_answers_alike() {
    let larger = "xx2001:db8::1/64yy";
    let slice = &larger[2..larger.len() - 2];
    let format = Ipv6NetworkFormat::STANDARD;
    let expected = v6("2001:db8::1/64");
    let six = Ipv6NetworkFormat::builder().min_prefix(0).build().unwrap();
    assert_eq!(six, format);
    assert_eq!(Ipv6Network::parse(slice), Ok(expected));
    assert!(matches!(
        format.read(slice),
        Err(NetworkParserError::HostBits { .. })
    ));
    let slice = "xx2001:db8::/64yy";
    for text in [&slice[2..15], "2001:db8::/64"] {
        assert_eq!(format.read(text), Ok(v6("2001:db8::/64")));
        assert_eq!(format.read(text.as_bytes()), Ok(v6("2001:db8::/64")));
        assert_eq!(format.read(&text.to_owned()), Ok(v6("2001:db8::/64")));
        assert_eq!(format.try_read(text), Some(v6("2001:db8::/64")));
        assert!(format.is_valid(text));
    }
    let larger = "1.2.3.4.5.6.7.8";
    let address = Ipv4AddressFormat::STANDARD;
    assert_eq!(address.read(&larger[8..]), Ok(Ipv4Addr::new(5, 6, 7, 8)));
    assert_eq!(address.read(&larger[6..]), Err(syntax_v4("4.5.6.7.8")));
    let AddressParserError::Syntax { reason, index, .. } = address.read(&larger[6..]).unwrap_err()
    else {
        panic!("no syntax");
    };
    assert_eq!((reason, index), (AddressReason::OctetCount, 7));
    let eui = "--00-00-5E-00-53-0G";
    let EuiError::Syntax { reason, index, .. } =
        EuiFormat::STANDARD.read_u64(&eui[2..]).unwrap_err()
    else {
        panic!("no syntax");
    };
    assert_eq!((reason, index), (EuiReason::Digit, 16));
    assert_eq!(EuiFormat::STANDARD.try_read_u64(&eui[2..]), None);
    assert_eq!(
        EuiFormat::STANDARD.read_u64(&eui.as_bytes()[2..18]),
        Err(EuiFormat::STANDARD
            .read_u64("00-00-5E-00-53-0")
            .unwrap_err())
    );
}

fn syntax_v4(text: &str) -> AddressParserError {
    Ipv4AddressFormat::STANDARD.read(text).unwrap_err()
}

/// The text as given is answered borrowed: the same bytes of the caller's text, not a copy.
#[test]
fn the_text_as_given_is_the_callers_own() {
    let text = "2001:DB8::/32";
    assert!(core::ptr::eq(
        Ipv6NetworkFormat::STANDARD.read_str(text).unwrap(),
        text
    ));
    let text = "00:00:5e:00:53:01";
    assert!(core::ptr::eq(
        EuiFormat::STANDARD
            .try_read_str(text.as_bytes())
            .unwrap()
            .as_bytes(),
        text.as_bytes()
    ));
    let text = "10.1.2.3";
    assert!(core::ptr::eq(
        Ipv4AddressFormat::STANDARD.read_str(text).unwrap(),
        text
    ));
    assert_eq!(
        Ipv4AddressFormat::STANDARD.read_str(b"1.2.3.\xFF"),
        Err(syntax_v4("1.2.3.\u{e9}"))
    );
    assert_eq!(Ipv6AddressFormat::STANDARD.try_read_str("::1::"), None);
}

/// The value function is handed the value's parts, once, and never for a text refused.
#[test]
fn the_value_function_is_handed_the_parts_once() {
    assert_eq!(
        Ipv4AddressFormat::STANDARD.read_value("192.0.2.1", |bits| bits),
        Ok(0xC000_0201)
    );
    assert_eq!(
        Ipv6AddressFormat::STANDARD.read_value("::ffff:1.2.3.4", |bits| bits),
        Ok(0xFFFF_0102_0304)
    );
    assert_eq!(
        Ipv4NetworkFormat::STANDARD.read_value("10.0.0.0/8", |bits, length| (bits, length)),
        Ok((0x0A00_0000, 8))
    );
    assert_eq!(
        EuiFormat::STANDARD.read_value("00-00-5E-00-53-01", |number| number),
        Ok(0x5E00_5301)
    );
    let mut called = 0;
    let refused = Ipv4NetworkFormat::STANDARD.read_value("10.0.0.1/8", |_, _| called += 1);
    assert!(matches!(refused, Err(NetworkParserError::HostBits { .. })));
    assert_eq!(
        Ipv4NetworkFormat::STANDARD.try_read_value("10.0.0.1/8", |_, _| called += 1),
        None
    );
    assert_eq!(called, 0);
}

/// A text of a value that is spelled as a format reads it but not as it writes it: an IPv4
/// address in decimal, an IPv6 address in groups of either case with a run of zeros compressed or
/// not, an EUI in either case with either separator.
fn spelled(random: &mut Random) -> String {
    match random.below(4) {
        0 => {
            let octets = random.next().to_be_bytes();
            format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
        }
        1 => {
            let groups: Vec<String> = (0..8)
                .map(|_| match random.below(3) {
                    0 => "0".to_owned(),
                    1 => format!("{:x}", random.next() as u16),
                    _ => format!("{:X}", random.next() as u16),
                })
                .collect();
            let text = groups.join(":");
            if random.below(2) == 0 {
                text.replacen(":0:0:", "::", 1)
            } else {
                text
            }
        }
        2 => {
            let text = spelled_address(random);
            format!("{text}/{}", random.below(140))
        }
        _ => {
            let octets = random.next().to_be_bytes();
            let separator = if random.below(2) == 0 { "-" } else { ":" };
            let count = if random.below(2) == 0 { 6 } else { 8 };
            let text: Vec<String> = octets[..count]
                .iter()
                .map(|octet| {
                    if random.below(2) == 0 {
                        format!("{octet:02x}")
                    } else {
                        format!("{octet:02X}")
                    }
                })
                .collect();
            text.join(separator)
        }
    }
}

fn spelled_address(random: &mut Random) -> String {
    if random.below(2) == 0 {
        Ipv4Addr::from(random.next() as u32 & (u32::MAX << random.below(33).min(31))).to_string()
    } else {
        let bits = (u128::from(random.next()) << 64) | u128::from(random.next());
        Ipv6Addr::from(bits & (u128::MAX << random.below(128))).to_string()
    }
}

/// What a format reads it writes, by value and by parts, into a text and into octets, to the one
/// spelling of the value, which reads back to the same value; `write_str` writes the text as given
/// where `read_str` reads it, and refuses as the read does.
#[test]
fn what_a_format_reads_it_writes() {
    let mut random = Random(0x2545_F491_4F6C_DD1D);
    let mut written = [0usize; 5];
    for round in 0..200_000 {
        let mut text = spelled(&mut random);
        if round % 4 == 0 {
            text.insert_str(
                random.below(text.len() + 1),
                random.text(&PIECES, 1).as_str(),
            );
        }
        if let Ok(address) = Ipv4AddressFormat::STANDARD.read(&text) {
            let mut by_value = String::from("^");
            let mut by_parts = Vec::from(*b"^");
            Ipv4AddressFormat::STANDARD
                .write(&mut by_value, address)
                .unwrap();
            Ipv4AddressFormat::STANDARD
                .write_parts(&mut by_parts, u32::from(address))
                .unwrap();
            assert_eq!(by_value.as_bytes(), by_parts);
            assert_eq!(by_value[1..], address.to_string());
            written[0] += 1;
        }
        if let Ok(address) = Ipv6AddressFormat::STANDARD.read(&text) {
            let mut by_value = String::new();
            Ipv6AddressFormat::STANDARD
                .write(&mut by_value, address)
                .unwrap();
            assert_eq!(by_value, address.to_string());
            assert_eq!(Ipv6AddressFormat::STANDARD.read(&by_value), Ok(address));
            written[1] += 1;
        }
        if let Ok(network) = Ipv4NetworkFormat::STANDARD.read(&text) {
            let mut by_parts = String::new();
            Ipv4NetworkFormat::STANDARD
                .write_parts(
                    &mut by_parts,
                    u32::from(network.address()),
                    network.prefix_length(),
                )
                .unwrap();
            assert_eq!(by_parts, network.to_string());
            assert_eq!(Ipv4NetworkFormat::STANDARD.read(&by_parts), Ok(network));
            written[2] += 1;
        }
        if let Ok(network) = Ipv6NetworkFormat::STANDARD.read(&text) {
            let mut by_value = Vec::new();
            Ipv6NetworkFormat::STANDARD
                .write(&mut by_value, network)
                .unwrap();
            assert_eq!(by_value, network.to_string().into_bytes());
            written[3] += 1;
        }
        for format in [EuiFormat::STANDARD, EUI64] {
            if let Ok(number) = format.read_u64(&text) {
                let mut by_value = String::new();
                format.write_parts(&mut by_value, number).unwrap();
                let mut by_bytes = String::new();
                format
                    .write(&mut by_bytes, &format.read(&text).unwrap())
                    .unwrap();
                assert_eq!(by_value, by_bytes);
                assert_eq!(by_value, text.replace(':', "-").to_uppercase());
                written[4] += 1;
            }
        }
        let mut given = String::new();
        let wrote = Ipv6NetworkFormat::STANDARD.write_str(&mut given, &text);
        assert_eq!(wrote, Ipv6NetworkFormat::STANDARD.read(&text).map(|_| ()));
        assert_eq!(given, if wrote.is_ok() { text.as_str() } else { "" });
        macro_rules! as_given {
            ($($format:expr),+) => {$(
                let mut given = String::from("^");
                let wrote = $format.write_str(&mut given, &text);
                assert_eq!(wrote, $format.read(&text).map(|_| ()), "{text:?}");
                assert_eq!($format.is_writable_str(&text), wrote.is_ok());
                assert_eq!(given[1..], *if wrote.is_ok() { text.as_str() } else { "" });
            )+};
        }
        as_given!(
            Ipv4AddressFormat::STANDARD,
            Ipv6AddressFormat::STANDARD,
            Ipv4NetworkFormat::STANDARD,
            EuiFormat::STANDARD,
            EUI64
        );
    }
    assert!(written.iter().all(|&count| count > 2_000), "{written:?}");
}

/// A write is refused for what the format's read refuses, with the same error, and a refused write
/// leaves the sink as it was.
#[test]
fn a_refused_write_writes_nothing_and_answers_as_the_read() {
    let within = Ipv4AddressFormat::builder()
        .within(&[v4("10.0.0.0/8")])
        .excluding(&[v4("10.9.0.0/16")])
        .build()
        .unwrap();
    for (address, constraint) in [
        (Ipv4Addr::new(11, 0, 0, 1), Some(AddressConstraint::Within)),
        (
            Ipv4Addr::new(10, 9, 0, 1),
            Some(AddressConstraint::Excluding),
        ),
        (Ipv4Addr::new(10, 8, 0, 1), None),
    ] {
        let mut sink = String::from("kept");
        let wrote = within.write(&mut sink, address);
        assert_eq!(
            wrote.err(),
            constraint.map(|_| within.read(&address.to_string()).unwrap_err())
        );
        assert_eq!(within.is_writable(address), constraint.is_none());
        assert_eq!(
            within.is_writable_parts(u32::from(address)),
            constraint.is_none()
        );
        if constraint.is_some() {
            assert_eq!(sink, "kept");
        } else {
            assert_eq!(sink, format!("kept{address}"));
        }
    }
    let format = Ipv6NetworkFormat::builder()
        .min_prefix(16)
        .max_prefix(64)
        .excluding(&[v6("2001:db8:1::/48")])
        .build()
        .unwrap();
    for (text, error) in [
        ("2001:db8::1/64", Some("HostBits")),
        (
            "2000::/8",
            Some("Bound { constraint: MinPrefix, bound: 16 }"),
        ),
        (
            "2001:db8::/96",
            Some("Bound { constraint: MaxPrefix, bound: 64 }"),
        ),
        (
            "2001:db8:1::/56",
            Some("Constraint { constraint: Excluding }"),
        ),
        ("2001:db8:2::/56", None),
    ] {
        let network = v6(text);
        let mut sink = b"kept".to_vec();
        let wrote = format.write(&mut sink, network);
        assert_eq!(wrote.err().map(|e| format!("{e:?}")).as_deref(), error);
        assert_eq!(wrote.err(), format.read(text).err());
        let mut parts = b"kept".to_vec();
        let (bits, length) = (u128::from(network.address()), network.prefix_length());
        assert_eq!(format.write_parts(&mut parts, bits, length), wrote);
        assert_eq!(sink, parts);
        assert_eq!(format.is_writable(network), error.is_none());
        let expected = if error.is_some() {
            "kept".to_owned()
        } else {
            format!("kept{text}")
        };
        assert_eq!(sink, expected.as_bytes());
    }
    // What no network holds is refused as unwritable, under every option.
    let mut sink = String::new();
    for length in [33u8, 200, u8::MAX] {
        assert_eq!(
            Ipv4NetworkFormat::STANDARD.write_parts(&mut sink, 0, length),
            Err(unwritable_network())
        );
        assert!(!Ipv4NetworkFormat::STANDARD.is_writable_parts(0, length));
    }
    assert_eq!(
        Ipv6NetworkFormat::STANDARD.write_parts(&mut sink, 0, 129),
        Err(unwritable_network())
    );
    assert!(sink.is_empty());
}

fn unwritable_network() -> NetworkParserError {
    let error = Ipv4NetworkFormat::STANDARD
        .write_parts(&mut String::new(), 0, 33)
        .unwrap_err();
    assert!(matches!(
        error,
        NetworkParserError::Unwritable {
            reason: UnwritableReason::PrefixLength,
            ..
        }
    ));
    error
}

/// An EUI of the format's width is written; a number past it, or octets of another length, is
/// unwritable and writes nothing.
#[test]
fn an_eui_of_another_width_is_unwritable() {
    let mut sink = String::from("kept");
    for (format, number, writable) in [
        (EuiFormat::STANDARD, 0xFFFF_FFFF_FFFF, true),
        (EuiFormat::STANDARD, 0x1_0000_0000_0000, false),
        (EuiFormat::STANDARD, u64::MAX, false),
        (EUI64, u64::MAX, true),
        (EUI64, 0, true),
    ] {
        assert_eq!(format.is_writable_parts(number), writable);
        let mut wrote = sink.clone();
        let answer = format.write_parts(&mut wrote, number);
        if writable {
            assert_eq!(answer, Ok(()));
        } else {
            assert!(matches!(
                answer,
                Err(EuiError::Unwritable {
                    reason: UnwritableReason::EuiWidth,
                    ..
                })
            ));
            assert_eq!(wrote, sink);
        }
    }
    for (format, length) in [(EuiFormat::STANDARD, 6), (EUI64, 8)] {
        for given in [0, 1, 5, 6, 7, 8, 9, 16] {
            let octets = vec![0xAB; given];
            assert_eq!(format.is_writable(&octets), given == length);
            let answer = format.write(&mut sink, &octets);
            assert_eq!(answer.is_ok(), given == length);
        }
    }
    assert_eq!(sink, "keptAB-AB-AB-AB-AB-ABAB-AB-AB-AB-AB-AB-AB-AB");
    assert_eq!(
        format!("{:?}", EuiFormat::STANDARD),
        "EuiFormat { width: Eui48 }"
    );
    assert_eq!(EuiWidth::Eui48.bits(), 48);
    assert_eq!(EuiWidth::Eui64.bits(), 64);
    assert_eq!(EuiWidth::default(), EuiWidth::Eui48);
}

/// A format's accessors answer what it holds, and a format built again from them is equal.
#[test]
fn a_format_built_again_from_its_accessors_is_equal() {
    let format = Ipv4NetworkFormat::builder()
        .min_prefix(0)
        .max_prefix(24)
        .within(&[v4("10.1.0.0/16"), v4("10.0.0.0/16"), v4("10.0.0.5/24")])
        .excluding(&[])
        .build()
        .unwrap();
    assert_eq!(format.min_prefix(), 0);
    assert_eq!(format.max_prefix(), 24);
    assert_eq!(format.excluding(), None);
    assert_eq!(
        format.within(),
        Some(&[v4("10.0.0.0/16"), v4("10.1.0.0/16")][..]),
        "the within of a network format is sorted, joins no halves and drops what another holds"
    );
    let again = Ipv4NetworkFormat::builder()
        .min_prefix(format.min_prefix())
        .max_prefix(format.max_prefix())
        .within(format.within().unwrap());
    assert_eq!(again.build().unwrap(), format);
    assert_eq!(Ipv4NetworkFormat::STANDARD.within(), None);
    assert_eq!(Ipv4NetworkFormat::STANDARD.min_prefix(), 0);
    assert_eq!(Ipv4NetworkFormat::STANDARD.max_prefix(), 32);
    assert_eq!(Ipv6NetworkFormat::STANDARD.max_prefix(), 128);
    assert_eq!(
        Ipv4NetworkFormat::builder().max_prefix(32).build().unwrap(),
        Ipv4NetworkFormat::default()
    );
    let address = Ipv6AddressFormat::builder()
        .within(&[v6("fe80::/10")])
        .excluding(&[v6("fe80::/64"), v6("fe80::1/64")])
        .build()
        .unwrap();
    assert_eq!(address.excluding(), Some(&[v6("fe80::/64")][..]));
    let again = Ipv6AddressFormat::builder()
        .within(address.within().unwrap())
        .excluding(address.excluding().unwrap())
        .build()
        .unwrap();
    assert_eq!(again, address);
    assert_eq!(Ipv6AddressFormat::default(), Ipv6AddressFormat::STANDARD);
    assert_eq!(EuiFormat::default(), EuiFormat::STANDARD);
    assert_eq!(EuiFormat::builder().width(EUI64.width()).build(), Ok(EUI64));
}

/// Options that admit nothing make no format, and say why.
#[test]
fn options_that_admit_nothing_make_no_format() {
    for (built, message) in [
        (
            Ipv4NetworkFormat::builder().min_prefix(33).build(),
            "min_prefix is above the width, 32",
        ),
        (
            Ipv4NetworkFormat::builder().max_prefix(33).build(),
            "max_prefix is above the width, 32",
        ),
        (
            Ipv4NetworkFormat::builder()
                .min_prefix(9)
                .max_prefix(8)
                .build(),
            "min_prefix is above max_prefix",
        ),
        (
            Ipv4NetworkFormat::builder().within(&[]).build(),
            "within is empty, which admits no network",
        ),
    ] {
        assert_eq!(built.unwrap_err().to_string(), message);
    }
    assert_eq!(
        Ipv6NetworkFormat::builder()
            .min_prefix(129)
            .build()
            .unwrap_err()
            .to_string(),
        "min_prefix is above the width, 128"
    );
    assert_eq!(
        Ipv6AddressFormat::builder()
            .within(&[])
            .build()
            .unwrap_err()
            .to_string(),
        "within is empty, which admits no address"
    );
}

/// A format and its builder are made in a `static` where they hold no list, and one format is
/// shared between threads and does not change.
#[test]
fn a_format_is_shared_between_threads_and_does_not_change() {
    static EUI: EuiFormat = EuiFormat::new(EuiWidth::Eui64);
    static NETWORK: Ipv4NetworkFormat = Ipv4NetworkFormat::STANDARD;
    let held = std::sync::Arc::new(
        Ipv6AddressFormat::builder()
            .within(&[v6("2001:db8::/32")])
            .build()
            .unwrap(),
    );
    let copy = (*held).clone();
    let threads: Vec<_> = (0..4u128)
        .map(|n| {
            let held = held.clone();
            std::thread::spawn(move || {
                let address = Ipv6Addr::from((0x2001_0db8_u128 << 96) | n);
                let mut text = String::new();
                held.write(&mut text, address).unwrap();
                assert!(held.read(&text).is_ok());
                assert!(EUI.is_valid("00-00-00-00-00-00-00-00"));
                assert!(NETWORK.is_valid("0.0.0.0/0"));
                assert!(!held.is_valid("2001:db9::"));
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(*held, copy);
}

/// The pieces of a text that the six other formats are asked of: of names, addresses, ports,
/// mailboxes, references and templates.
const NAMED: [&str; 40] = [
    "a",
    "B",
    "z9",
    "-",
    ".",
    ".",
    "xn--bcher-kva",
    "XN--",
    "b\u{fc}cher",
    "\u{5d0}",
    "\u{200d}",
    "1",
    "255",
    "0",
    ":",
    ":",
    "80",
    "065536",
    "[",
    "]",
    "::1",
    "@",
    "\"",
    "%41",
    "%",
    "/",
    "//",
    "?",
    "#",
    "{",
    "}",
    "+",
    ",",
    "*",
    ":3",
    "s:",
    "http:",
    "\u{e9}",
    " ",
    "\u{1f600}",
];

fn named(random: &mut Random) -> String {
    match random.below(6) {
        0 => {
            let labels: Vec<String> = (0..1 + random.below(3))
                .map(|_| random.text(&NAMED[..11], 3))
                .collect();
            labels.join(".")
        }
        1 => format!("{}:{}", random.text(&NAMED[..11], 4), random.below(70_000)),
        2 => format!(
            "{}@{}",
            random.text(&NAMED[..8], 3),
            random.text(&NAMED[..8], 3)
        ),
        3 => format!(
            "http://{}/{}",
            random.text(&NAMED[..8], 3),
            random.text(&NAMED, 3)
        ),
        4 => format!("{{{}}}", random.text(&NAMED[..4], 3)),
        _ => random.text(&NAMED, 8),
    }
}

/// The parts that a write by parts takes of a host, its name's text being its U-label form.
fn parts_of(host: &Host) -> HostParts<'_> {
    match host {
        Host::Name(name) => HostParts::Name {
            text: name.unicode(),
            idn: name.is_internationalized(),
        },
        Host::Ipv4(address) => HostParts::Ipv4(u32::from(*address)),
        Host::Ipv6(address) => HostParts::Ipv6(u128::from(*address)),
        _ => unreachable!("a host of a kind the test does not know"),
    }
}

/// A read of a text, of its octets and of an owned copy answer alike; the quiet read and the check
/// answer as the read; `read_str` answers the caller's own text; and `write_str` writes the text as
/// given where it reads it, and refuses as the read does.
macro_rules! read_alike {
    ($format:expr, $text:expr) => {{
        let (format, text) = (&$format, $text);
        let read = format.read(text);
        assert_eq!(format.read(text.as_bytes()), read, "{text:?}");
        assert_eq!(format.read(&text.to_owned()), read, "{text:?}");
        assert_eq!(format.try_read(text), read.clone().ok(), "{text:?}");
        assert_eq!(format.is_valid(text), read.is_ok(), "{text:?}");
        let given = format.read_str(text);
        assert_eq!(given.map(|_| ()), read.clone().map(|_| ()), "{text:?}");
        if let Ok(given) = given {
            assert!(core::ptr::eq(given, text));
        }
        assert_eq!(format.try_read_str(text).is_some(), read.is_ok());
        let mut sink = String::from("^");
        let wrote = format.write_str(&mut sink, text);
        assert_eq!(wrote, read.clone().map(|_| ()), "{text:?}");
        assert_eq!(format.is_writable_str(text), read.is_ok());
        assert_eq!(sink[1..], *if read.is_ok() { text } else { "" });
        read
    }};
}

/// What each of the six reads it writes, by value, by parts where there are parts, into a text and
/// into octets, to the one spelling of the value, which reads back to the same value; and what a
/// value function is handed is what a write by parts takes back.
#[test]
fn what_a_host_name_host_mailbox_reference_or_template_format_reads_it_writes() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut written = [0usize; 7];
    let uri = IriFormat::new(IriGrammar::Uri);
    for _ in 0..100_000 {
        let text = named(&mut random);
        let text = text.as_str();
        quiet_alike(text, &uri);
        if let Ok(name) = read_alike!(HostNameFormat::STANDARD, text) {
            let mut by_value = String::new();
            HostNameFormat::STANDARD
                .write(&mut by_value, &name)
                .unwrap();
            assert_eq!(by_value, name.unicode());
            let mut octets = Vec::new();
            HostNameFormat::STANDARD.write(&mut octets, &name).unwrap();
            assert_eq!(octets, by_value.as_bytes());
            assert_eq!(HostNameFormat::STANDARD.read(&by_value).as_ref(), Ok(&name));
            assert!(HostNameFormat::STANDARD.is_writable(&name));
            let handed = HostNameFormat::STANDARD.read_value(text, |given, idn| {
                assert!(core::ptr::eq(given, text));
                idn
            });
            assert_eq!(handed, Ok(name.is_internationalized()));
            written[0] += 1;
        }
        if let Ok(host) = read_alike!(HostFormat::STANDARD, text) {
            let mut by_value = String::from("^");
            HostFormat::STANDARD.write(&mut by_value, &host).unwrap();
            let mut by_parts = Vec::from(*b"^");
            HostFormat::STANDARD
                .write_parts(&mut by_parts, parts_of(&host))
                .unwrap();
            assert_eq!(by_value.as_bytes(), by_parts, "{text:?}");
            assert_eq!(by_value[1..], host.to_string());
            assert_eq!(
                HostFormat::STANDARD.read(&by_value[1..]).as_ref(),
                Ok(&host)
            );
            let again = HostFormat::STANDARD
                .read_value(text, |parts| {
                    let mut sink = String::new();
                    HostFormat::STANDARD.write_parts(&mut sink, parts).unwrap();
                    sink
                })
                .unwrap();
            assert_eq!(HostFormat::STANDARD.read(&again).as_ref(), Ok(&host));
            written[1] += 1;
        }
        if let Ok(host_port) = read_alike!(HostPortFormat::STANDARD, text) {
            let mut by_value = String::new();
            HostPortFormat::STANDARD
                .write(&mut by_value, &host_port)
                .unwrap();
            assert_eq!(by_value, host_port.to_string());
            let mut by_parts = String::new();
            HostPortFormat::STANDARD
                .write_parts(&mut by_parts, parts_of(host_port.host()), host_port.port())
                .unwrap();
            assert_eq!(by_value, by_parts);
            assert_eq!(
                HostPortFormat::STANDARD.read(&by_value).as_ref(),
                Ok(&host_port)
            );
            let again = HostPortFormat::STANDARD
                .read_value(text, |host, port| {
                    let mut sink = String::new();
                    HostPortFormat::STANDARD
                        .write_parts(&mut sink, host, port)
                        .unwrap();
                    sink
                })
                .unwrap();
            assert_eq!(
                HostPortFormat::STANDARD.read(&again).as_ref(),
                Ok(&host_port)
            );
            written[2] += 1;
        }
        if let Ok(mailbox) = read_alike!(MailboxFormat::STANDARD, text) {
            let mut by_value = Vec::new();
            MailboxFormat::STANDARD
                .write(&mut by_value, &mailbox)
                .unwrap();
            assert_eq!(by_value, text.as_bytes());
            let at = MailboxFormat::STANDARD
                .read_value(text, |given, at| (given.len(), at))
                .unwrap();
            assert_eq!(at, (text.len(), mailbox.local_part().len()));
            written[3] += 1;
        }
        for (format, slot) in [(&IriFormat::STANDARD, 4), (&uri, 5)] {
            if let Ok(iri) = read_alike!(format, text) {
                let mut by_value = String::new();
                format.write(&mut by_value, &iri).unwrap();
                assert_eq!(by_value, text);
                let parts = format.read_value(text, |_, parts| parts).unwrap();
                assert_eq!(sliced(text, parts), whole(&iri), "{text:?}");
                written[slot] += 1;
            }
        }
        if let Ok(template) = read_alike!(UriTemplateFormat::STANDARD, text) {
            let mut by_value = String::new();
            UriTemplateFormat::STANDARD
                .write(&mut by_value, &template)
                .unwrap();
            assert_eq!(by_value, text);
            assert_eq!(
                UriTemplateFormat::STANDARD.read_value(text, |_, level| level),
                Ok(template.level())
            );
            written[6] += 1;
        }
    }
    assert!(written.iter().all(|&count| count > 1_500), "{written:?}");
}

/// Each format's quiet read by a value function hands what its read by a value function hands, the
/// parts whole, a name's text among them, and answers `None` where that read refuses.
fn quiet_alike(text: &str, uri: &IriFormat) {
    let name = HostNameFormat::STANDARD;
    assert_eq!(
        name.try_read_value(text, |given, idn| (given, idn)),
        name.read_value(text, |given, idn| (given, idn)).ok(),
        "{text:?}"
    );
    let host = HostFormat::STANDARD;
    assert_eq!(
        host.try_read_value(text, |parts| parts),
        host.read_value(text, |parts| parts).ok(),
        "{text:?}"
    );
    let host_port = HostPortFormat::STANDARD;
    assert_eq!(
        host_port.try_read_value(text, |parts, port| (parts, port)),
        host_port.read_value(text, |parts, port| (parts, port)).ok(),
        "{text:?}"
    );
    let mailbox = MailboxFormat::STANDARD;
    assert_eq!(
        mailbox.try_read_value(text, |given, at| (given, at)),
        mailbox.read_value(text, |given, at| (given, at)).ok(),
        "{text:?}"
    );
    for format in [&IriFormat::STANDARD, uri] {
        assert_eq!(
            format.try_read_value(text, |given, parts| (given, parts)),
            format.read_value(text, |given, parts| (given, parts)).ok(),
            "{text:?}"
        );
    }
    let template = UriTemplateFormat::STANDARD;
    assert_eq!(
        template.try_read_value(text, |given, level| (given, level)),
        template
            .read_value(text, |given, level| (given, level))
            .ok(),
        "{text:?}"
    );
}

type Whole<'a> = [Option<&'a str>; 7];

fn whole(iri: &Iri) -> Whole<'_> {
    [
        iri.scheme(),
        iri.userinfo(),
        iri.host(),
        iri.port(),
        Some(iri.path()),
        iri.query(),
        iri.fragment(),
    ]
}

fn sliced(text: &str, parts: IriParts) -> Whole<'_> {
    let part = |range: Option<core::ops::Range<usize>>| range.map(|range| &text[range]);
    [
        part(parts.scheme()),
        part(parts.userinfo()),
        part(parts.host()),
        part(parts.port()),
        Some(&text[parts.path()]),
        part(parts.query()),
        part(parts.fragment()),
    ]
}

/// The value function is handed the parts once, and never for a text refused; a slice's index is
/// of the slice.
#[test]
fn a_value_function_of_a_name_or_a_reference_is_handed_its_parts_once() {
    let mut called = 0;
    let format = HostPortFormat::builder().min_port(1000).build().unwrap();
    assert!(matches!(
        format.read_value("a:80", |_, _| called += 1),
        Err(HostPortParserError::Bound { .. })
    ));
    assert_eq!(format.try_read_value("a:80", |_, _| called += 1), None);
    assert!(
        HostNameFormat::STANDARD
            .read_value("a..b", |_, _| called += 1)
            .is_err()
    );
    assert!(
        HostFormat::STANDARD
            .read_value("1.2.3", |_| called += 1)
            .is_err()
    );
    assert!(
        MailboxFormat::STANDARD
            .read_value("a@", |_, _| called += 1)
            .is_err()
    );
    assert!(
        IriFormat::STANDARD
            .read_value("a b", |_, _| called += 1)
            .is_err()
    );
    assert!(
        UriTemplateFormat::STANDARD
            .read_value("{a", |_, _| called += 1)
            .is_err()
    );
    assert_eq!(called, 0);
    assert_eq!(
        HostPortFormat::STANDARD.read_value("[::1]:080", |host, port| {
            called += 1;
            (host, port)
        }),
        Ok((HostParts::Ipv6(1), Some(80)))
    );
    assert_eq!(called, 1);
    assert_eq!(
        HostFormat::STANDARD.read_value("192.0.2.1", |host| host),
        Ok(HostParts::Ipv4(0xC000_0201))
    );
    assert_eq!(
        HostPortFormat::STANDARD.read_value("Example.COM:1", |host, _| host),
        Ok(HostParts::Name {
            text: "Example.COM",
            idn: false
        })
    );
    let larger = "--a@b..c--";
    let HostNameParserError::Syntax { reason, index, .. } =
        HostNameFormat::STANDARD.read(&larger[4..8]).unwrap_err()
    else {
        panic!("no syntax");
    };
    assert_eq!((reason, index), (HostNameReason::EmptyLabel, Some(2)));
    let HostPortParserError::Syntax { reason, index, .. } =
        HostPortFormat::STANDARD.read(&larger[4..8]).unwrap_err()
    else {
        panic!("no syntax");
    };
    assert_eq!(
        (reason, index),
        (HostPortReason::Host(HostReason::EmptyLabel), Some(2))
    );
}

/// A write is refused for what the format's read refuses, with the same error, and a refused write
/// leaves the sink as it was.
#[test]
fn a_refused_write_of_a_name_or_a_reference_writes_nothing_and_answers_as_the_read() {
    // A name of a U-label, read where it is read and written where it is refused: the write
    // refuses it as the read of the text it would have appended, its U-labels, index and all. A
    // name read from its A-labels is written as its U-labels, and refused alike.
    let ascii = HostNameFormat::builder().refuse_idn(true).build().unwrap();
    for spelling in ["b\u{fc}cher.example", "XN--BCHER-KVA.example"] {
        let name: HostName = spelling.parse().unwrap();
        let read = ascii.read(spelling).map(|_| ());
        assert!(matches!(
            read,
            Err(HostNameParserError::Syntax {
                reason: HostNameReason::InternationalizedLabel,
                index: Some(0),
                ..
            })
        ));
        let wrote = kept(|sink| ascii.write(sink, &name), read);
        assert!(matches!(
            wrote,
            Err(HostNameParserError::Syntax {
                reason: HostNameReason::InternationalizedLabel,
                index: Some(0),
                ..
            })
        ));
        assert!(!ascii.is_writable(&name));
        // A text is written as given, and refused with the read's own error, its index among it.
        assert_eq!(
            kept(
                |sink| ascii.write_str(sink, spelling),
                ascii.read(spelling).map(|_| ())
            ),
            ascii.read(spelling).map(|_| ())
        );
    }
    // The bounds on a port, and a host and port of no port.
    let ports = HostPortFormat::builder()
        .min_port(1000)
        .max_port(2000)
        .refuse_no_port(true)
        .build()
        .unwrap();
    for (text, error) in [
        ("a:80", Some("Bound { constraint: MinPort, bound: 1000 }")),
        (
            "[::1]:2001",
            Some("Bound { constraint: MaxPort, bound: 2000 }"),
        ),
        // The text written is `a`, of no `:`, so its length is 1 where the read of `a:` says 2.
        ("a", Some("Syntax { reason: MissingPort, index: Some(1) }")),
        ("a:", Some("Syntax { reason: MissingPort, index: Some(1) }")),
        (
            "[::1]",
            Some("Syntax { reason: MissingPort, index: Some(5) }"),
        ),
        ("a:1500", None),
    ] {
        let host_port: HostPort = text.parse().unwrap();
        let written = host_port.to_string();
        let read = ports.read(written.as_str()).map(|_| ());
        let wrote = kept(|sink| ports.write(sink, &host_port), read);
        assert_eq!(wrote.err().map(|e| format!("{e:?}")).as_deref(), error);
        let by_parts = kept(
            |sink| ports.write_parts(sink, parts_of(host_port.host()), host_port.port()),
            wrote,
        );
        assert_eq!(by_parts.is_ok(), ports.is_writable(&host_port));
        assert_eq!(
            ports.is_writable_parts(parts_of(host_port.host()), host_port.port()),
            error.is_none()
        );
    }
    // A name's text given as parts is judged as a host name, so that no address's text is written
    // as a name; and what is refused writes nothing.
    for text in ["a..b", "1.2.3.4", "a b", "", "::1"] {
        let name = HostParts::Name { text, idn: false };
        let mut sink = String::from("kept");
        let host = HostFormat::STANDARD.write_parts(&mut sink, name);
        assert!(matches!(host, Err(HostError::Syntax { .. })), "{text:?}");
        assert!(!HostFormat::STANDARD.is_writable_parts(name));
        assert!(matches!(
            HostPortFormat::STANDARD.write_parts(&mut sink, name, Some(1)),
            Err(HostPortParserError::Syntax { .. })
        ));
        assert_eq!(sink, "kept");
    }
    // A name's `idn` is not read: the text says it, and is judged as a read judges it, at the
    // internationalized label's start in the name's text, before the port's absence.
    let mut sink = String::new();
    let both = HostPortFormat::builder()
        .refuse_idn(true)
        .refuse_no_port(true)
        .build()
        .unwrap();
    for format in [ascii_ports(), both] {
        let refused = format.write_parts(
            &mut sink,
            HostParts::Name {
                text: "a.b\u{fc}cher.example",
                idn: false,
            },
            None,
        );
        assert_eq!(
            refused,
            format.read("a.b\u{fc}cher.example").map(|_| ()),
            "{format:?}"
        );
        assert!(matches!(
            refused,
            Err(HostPortParserError::Syntax {
                reason: HostPortReason::Host(HostReason::InternationalizedLabel),
                index: Some(2),
                ..
            })
        ));
        assert!(!format.is_writable_parts(
            HostParts::Name {
                text: "a.b\u{fc}cher.example",
                idn: false,
            },
            Some(1)
        ));
    }
    assert!(sink.is_empty());
    // A value's host that is a name of an A-label is refused as the read of its U-labels, at the
    // label's start, before its port's absence, at the length of the text written; an address is
    // no name.
    let both = HostPortFormat::builder()
        .refuse_idn(true)
        .refuse_no_port(true)
        .build()
        .unwrap();
    for (text, error) in [
        (
            "a.xn--bcher-kva.example",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(2) }",
        ),
        (
            "xn--bcher-kva.example:1",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
        ("example", "Syntax { reason: MissingPort, index: Some(7) }"),
        ("[::1]", "Syntax { reason: MissingPort, index: Some(5) }"),
        ("1.2.3.4:", "Syntax { reason: MissingPort, index: Some(7) }"),
    ] {
        let host_port: HostPort = text.parse().unwrap();
        let written = host_port.to_string();
        let wrote = kept(
            |sink| both.write(sink, &host_port),
            both.read(written.as_str()).map(|_| ()),
        );
        assert_eq!(format!("{:?}", wrote.unwrap_err()), error, "{text}");
        assert!(!both.is_writable(&host_port));
    }
    assert!(
        HostNameFormat::STANDARD.is_writable(&"a".parse().unwrap())
            && HostFormat::STANDARD.is_writable(&"::1".parse().unwrap())
    );
    // A mailbox, a reference and a template are written as their text, held to the format's
    // options.
    let wide = MailboxFormat::builder()
        .allow_internationalized(true)
        .allow_dot_atom_domain(true)
        .build()
        .unwrap();
    let mailbox: Mailbox = wide.read("\u{e9}@a").unwrap();
    let wrote = kept(
        |sink| MailboxFormat::STANDARD.write(sink, &mailbox),
        MailboxFormat::STANDARD.read("\u{e9}@a").map(|_| ()),
    );
    assert!(matches!(wrote, Err(MailboxParserError::Syntax { .. })));
    let short = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .max_length(4)
        .build()
        .unwrap();
    let mailbox = wide.read("ab@cd").unwrap();
    let wrote = kept(
        |sink| short.write(sink, &mailbox),
        short.read("ab@cd").map(|_| ()),
    );
    assert!(matches!(
        wrote,
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MaxLength,
            count: 5,
            bound: 4,
            ..
        })
    ));
    assert!(!short.is_writable(&mailbox));
    let https = IriFormat::builder().schemes(&["HTTPS"]).build().unwrap();
    let iri: Iri = IriFormat::STANDARD.read("ftp://a").unwrap();
    let wrote = kept(
        |sink| https.write(sink, &iri),
        https.read("ftp://a").map(|_| ()),
    );
    assert!(matches!(
        wrote,
        Err(IriParserError::Constraint {
            constraint: IriConstraint::Schemes,
            scheme_end: Some(3),
            ..
        })
    ));
    // A reference is written as its text, so its write refuses it as a read of the text does,
    // index and all: the four options' reasons before `schemes`.
    let relative = IriFormat::STANDARD.read("/a#f").unwrap();
    for (format, error) in [
        (
            IriFormat::builder().refuse_relative(true).build().unwrap(),
            "Syntax { reason: MissingScheme, index: 0 }",
        ),
        (
            IriFormat::builder().refuse_fragment(true).build().unwrap(),
            "Syntax { reason: Fragment, index: 2 }",
        ),
        (
            IriFormat::builder()
                .refuse_fragment(true)
                .schemes(&["s"])
                .build()
                .unwrap(),
            "Syntax { reason: Fragment, index: 2 }",
        ),
        (
            IriFormat::builder()
                .refuse_relative(true)
                .refuse_fragment(true)
                .build()
                .unwrap(),
            "Syntax { reason: MissingScheme, index: 0 }",
        ),
    ] {
        let wrote = kept(
            |sink| format.write(sink, &relative),
            format.read("/a#f").map(|_| ()),
        );
        assert_eq!(format!("{:?}", wrote.unwrap_err()), error);
        assert!(!format.is_writable(&relative));
    }
    let iri = IriFormat::STANDARD.read("http://\u{e9}").unwrap();
    let uri = IriFormat::new(IriGrammar::Uri);
    let wrote = kept(
        |sink| uri.write(sink, &iri),
        uri.read("http://\u{e9}").map(|_| ()),
    );
    assert!(matches!(
        wrote,
        Err(IriParserError::Syntax { index: 7, .. })
    ));
    assert!(!uri.is_writable(&iri));
    let level = UriTemplateFormat::builder().max_level(1).build().unwrap();
    let template: UriTemplate = UriTemplateFormat::STANDARD.read("{+a}").unwrap();
    let wrote = kept(
        |sink| level.write(sink, &template),
        level.read("{+a}").map(|_| ()),
    );
    assert!(matches!(
        wrote,
        Err(UriTemplateParserError::Bound {
            constraint: UriTemplateConstraint::MaxLevel,
            bound: 1,
            ..
        })
    ));
    assert!(!level.is_writable(&template));
}

fn ascii_ports() -> HostPortFormat {
    HostPortFormat::builder().refuse_idn(true).build().unwrap()
}

/// What a refused write answers: the read's refusal of the text it would have appended, the same
/// reason and the same index into that text. Nothing is appended.
fn kept<E: PartialEq + core::fmt::Debug>(
    write: impl Fn(&mut String) -> Result<(), E>,
    read: Result<(), E>,
) -> Result<(), E> {
    let mut sink = String::from("kept");
    let wrote = write(&mut sink);
    assert_eq!(wrote, read);
    if wrote.is_err() {
        assert_eq!(sink, "kept");
    }
    wrote
}

/// A length is refused with the text's count of code points, which the read counts once it
/// refuses, and with the bound in force; the quiet read and the check count nothing.
#[test]
fn a_length_refusal_carries_the_count_and_the_bound() {
    let text = format!("s:/{}", "\u{e9}".repeat(9000));
    assert!(matches!(
        IriFormat::STANDARD.read(&text),
        Err(IriParserError::Length {
            constraint: IriConstraint::MaxLength,
            count: 9003,
            bound: 8192,
            ..
        })
    ));
    assert_eq!(IriFormat::STANDARD.try_read(&text), None);
    let least = UriTemplateFormat::builder().min_length(5).build().unwrap();
    assert!(matches!(
        least.read("{\u{1f600}}"),
        Err(UriTemplateParserError::Length {
            constraint: UriTemplateConstraint::MinLength,
            count: 3,
            bound: 5,
            ..
        })
    ));
    // An ill-formed subpart is one code point.
    let mut octets = b"s:/".to_vec();
    octets.extend(std::iter::repeat_n([0xE2u8, 0x82], 8190).flatten());
    assert!(matches!(
        IriFormat::STANDARD.read(&octets),
        Err(IriParserError::Length { count: 8193, .. })
    ));
    let long = format!("a@{}", "b".repeat(2000));
    let format = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .build()
        .unwrap();
    assert!(matches!(
        format.read(&long),
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MaxLength,
            count: 2002,
            bound: 1024,
            ..
        })
    ));
    assert_eq!(MailboxFormat::STANDARD.max_length(), 1024);
    assert_eq!(format.max_length(), 1024);
    assert_eq!(IriFormat::STANDARD.max_length(), 8192);
    assert_eq!(UriTemplateFormat::STANDARD.max_length(), 8192);
}

/// A write by parts appends a name's text as given, where a write by value appends its U-label
/// form; both read back to an equal host, and to an equal host and port.
#[test]
fn a_write_by_parts_appends_a_names_text_as_given() {
    let host = HostFormat::STANDARD.read("Example.COM").unwrap();
    let (mut parts, mut value) = (String::new(), String::new());
    HostFormat::STANDARD
        .read_value("Example.COM", |given| {
            HostFormat::STANDARD.write_parts(&mut parts, given)
        })
        .unwrap()
        .unwrap();
    HostFormat::STANDARD.write(&mut value, &host).unwrap();
    assert_eq!(
        (parts.as_str(), value.as_str()),
        ("Example.COM", "example.com")
    );
    assert_eq!(HostFormat::STANDARD.read(&parts), Ok(host.clone()));
    let host_port = HostPortFormat::STANDARD.read("Example.COM:080").unwrap();
    let (mut parts, mut value) = (String::new(), String::new());
    HostPortFormat::STANDARD
        .read_value("Example.COM:080", |given, port| {
            HostPortFormat::STANDARD.write_parts(&mut parts, given, port)
        })
        .unwrap()
        .unwrap();
    HostPortFormat::STANDARD
        .write(&mut value, &host_port)
        .unwrap();
    assert_eq!(
        (parts.as_str(), value.as_str()),
        ("Example.COM:80", "example.com:80")
    );
    assert_eq!(HostPortFormat::STANDARD.read(&parts), Ok(host_port));
}

/// A mailbox's length is judged only with `allow_dot_atom_domain`: a text past 1,024 code points
/// that the format of no option reads is refused by its grammar, and a `min_length` refusal
/// carries `min_length` as its bound, counted in code points.
#[test]
fn a_mailbox_is_judged_by_its_length_only_with_a_dot_atom_domain() {
    let long = format!("{}@example.com", "a".repeat(2000));
    let refused = MailboxFormat::STANDARD.read(&long);
    assert!(matches!(
        refused,
        Err(MailboxParserError::Syntax {
            reason: MailboxReason::LocalPartTooLong,
            index: None,
            ..
        })
    ));
    let mut text = String::new();
    assert_eq!(
        MailboxFormat::STANDARD.write_str(&mut text, &long),
        refused.map(|_| ())
    );
    assert!(text.is_empty());
    let least = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .min_length(9)
        .build()
        .unwrap();
    let short = "\u{1f600}@\u{e9}.\u{1f600}";
    assert!(matches!(
        least.read(short),
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MinLength,
            count: 5,
            bound: 9,
            ..
        })
    ));
    assert_eq!(least.try_read(short), None);
}

/// The formats of the six answer what they hold, a format built again from its accessors is
/// equal, and options that admit nothing make no format, and say why.
#[test]
fn a_name_or_reference_format_built_again_is_equal_and_one_of_nothing_is_not_made() {
    let ports = HostPortFormat::builder()
        .refuse_idn(true)
        .min_port(1)
        .build()
        .unwrap();
    assert_eq!(
        (
            ports.refuse_idn(),
            ports.refuse_no_port(),
            ports.min_port(),
            ports.max_port()
        ),
        (true, false, 1, 65535)
    );
    let again = HostPortFormat::builder()
        .refuse_idn(ports.refuse_idn())
        .refuse_no_port(ports.refuse_no_port())
        .min_port(ports.min_port())
        .max_port(ports.max_port())
        .build();
    assert_eq!(again, Ok(ports));
    assert_eq!(
        HostPortFormat::builder()
            .min_port(0)
            .max_port(65535)
            .build(),
        Ok(HostPortFormat::STANDARD)
    );
    assert_eq!(HostPortFormat::default(), HostPortFormat::STANDARD);
    assert_eq!(HostNameFormat::default(), HostNameFormat::STANDARD);
    assert!(!HostNameFormat::STANDARD.refuse_idn());
    let names = HostNameFormat::builder().refuse_idn(true).build().unwrap();
    assert!(names.refuse_idn());
    assert_eq!(
        HostNameFormat::builder()
            .refuse_idn(names.refuse_idn())
            .build(),
        Ok(names)
    );
    assert_eq!(HostFormat::default(), HostFormat::STANDARD);
    assert_eq!(MailboxFormat::default(), MailboxFormat::STANDARD);
    assert_eq!(UriTemplateFormat::default(), UriTemplateFormat::STANDARD);
    assert_eq!(IriFormat::default(), IriFormat::STANDARD);
    assert_eq!(IriFormat::STANDARD.grammar(), IriGrammar::Iri);
    assert_eq!(IriGrammar::default(), IriGrammar::Iri);
    let iri = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .min_length(2)
        .max_length(100)
        .refuse_relative(true)
        .schemes(&["HTTP", "https", "http"])
        .refuse_fragment(true)
        .build()
        .unwrap();
    let schemes: Vec<&str> = iri
        .schemes()
        .unwrap()
        .iter()
        .map(|scheme| &**scheme)
        .collect();
    assert_eq!(schemes, ["http", "https"]);
    let again = IriFormat::builder()
        .grammar(iri.grammar())
        .min_length(iri.min_length())
        .max_length(iri.max_length())
        .refuse_relative(iri.refuse_relative())
        .schemes(&schemes)
        .refuse_fragment(iri.refuse_fragment())
        .build();
    assert_eq!(again.as_ref(), Ok(&iri));
    let template = UriTemplateFormat::builder()
        .min_length(1)
        .max_length(10)
        .max_level(2)
        .build()
        .unwrap();
    assert_eq!(
        (
            template.min_length(),
            template.max_length(),
            template.max_level()
        ),
        (1, 10, 2)
    );
    let mailbox = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .allow_internationalized(true)
        .min_length(3)
        .max_length(50)
        .build()
        .unwrap();
    let again = MailboxFormat::builder()
        .allow_dot_atom_domain(mailbox.allow_dot_atom_domain())
        .allow_internationalized(mailbox.allow_internationalized())
        .min_length(mailbox.min_length())
        .max_length(mailbox.max_length())
        .build();
    assert_eq!(again, Ok(mailbox));
    for (built, message) in [
        (
            HostPortFormat::builder()
                .min_port(2)
                .max_port(1)
                .build()
                .map(|_| ()),
            "min_port is above max_port",
        ),
        (
            MailboxFormat::builder()
                .allow_dot_atom_domain(true)
                .max_length(0)
                .build()
                .map(|_| ()),
            "max_length is 0, which admits no text",
        ),
        (
            MailboxFormat::builder()
                .allow_dot_atom_domain(true)
                .max_length(8193)
                .build()
                .map(|_| ()),
            "max_length is above 8192, the most there is",
        ),
        (
            IriFormat::builder().max_length(65537).build().map(|_| ()),
            "max_length is above 65536, the most there is",
        ),
        (
            IriFormat::builder().schemes(&[]).build().map(|_| ()),
            "schemes is empty, which admits no reference",
        ),
        (
            UriTemplateFormat::builder()
                .min_length(3)
                .max_length(2)
                .build()
                .map(|_| ()),
            "min_length is above max_length",
        ),
        (
            UriTemplateFormat::builder()
                .max_level(5)
                .build()
                .map(|_| ()),
            "max_level is outside 1 to 4",
        ),
        (
            UriTemplateFormat::builder()
                .max_level(0)
                .build()
                .map(|_| ()),
            "max_level is outside 1 to 4",
        ),
    ] {
        assert_eq!(built.unwrap_err().to_string(), message);
    }
}

/// A write judges its value under the options in the read's order: an address `within` and then
/// `excluding`, and a network its host bits, `min_prefix`, `max_prefix`, `within` and then
/// `excluding`. Each is a case of the hub's `writing-options.json` whose value two options or more
/// refuse, or whose value has host bits under an option, and each writes nothing and answers as
/// the read of the value's text.
#[test]
fn a_write_judges_the_options_in_the_order_of_the_read() {
    fn networks<N>(texts: &[&str], parse: fn(&str) -> N) -> Vec<N> {
        texts.iter().map(|text| parse(text)).collect()
    }
    type Address<'a, B> = (&'a str, &'a [&'a str], &'a [&'a str], B, AddressConstraint);
    let ipv4: &[Address<u32>] = &[
        (
            "writing-options.ipv4.50",
            &["10.0.0.0/8"],
            &["10.255.0.0/16"],
            0x0aff0000,
            AddressConstraint::Excluding,
        ),
        (
            "writing-options.ipv4.51",
            &["10.0.0.0/8"],
            &["10.255.0.0/16"],
            0x0affffff,
            AddressConstraint::Excluding,
        ),
        (
            "writing-options.ipv4.52",
            &["10.0.0.0/8"],
            &["10.255.0.0/16"],
            0x0b000000,
            AddressConstraint::Within,
        ),
        (
            "writing-options.ipv4.53",
            &["10.0.0.0/8"],
            &["0.0.0.0/0"],
            0x0a000001,
            AddressConstraint::Excluding,
        ),
        (
            "writing-options.ipv4.54",
            &["10.0.0.0/8"],
            &["0.0.0.0/0"],
            0x0b000000,
            AddressConstraint::Within,
        ),
        (
            "writing-options.ipv4.71",
            &["10.0.0.0/8"],
            &[],
            0x0b000000,
            AddressConstraint::Within,
        ),
    ];
    for &(id, within, excluding, bits, constraint) in ipv4 {
        let mut builder = Ipv4AddressFormat::builder().within(&networks(within, v4));
        if !excluding.is_empty() {
            builder = builder.excluding(&networks(excluding, v4));
        }
        let format = builder.build().unwrap();
        let address = Ipv4Addr::from(bits);
        let mut sink = String::from("kept");
        let wrote = format.write(&mut sink, address).unwrap_err();
        assert!(
            matches!(wrote, AddressParserError::Constraint { constraint: c, .. } if c == constraint),
            "{id}: {wrote:?}"
        );
        assert_eq!(format.write_parts(&mut sink, bits), Err(wrote), "{id}");
        assert_eq!(
            format.write_str(&mut sink, &address.to_string()),
            Err(wrote),
            "{id}"
        );
        assert_eq!(format.read(&address.to_string()), Err(wrote), "{id}");
        assert!(
            !format.is_writable(address) && !format.is_writable_parts(bits),
            "{id}"
        );
        assert_eq!(sink, "kept", "{id}");
    }
    let ipv6: &[Address<u128>] = &[
        (
            "writing-options.ipv6.37",
            &["2001:db8::/32"],
            &["2001:db8:1::/48"],
            0x20010db8000100000000000000000000,
            AddressConstraint::Excluding,
        ),
        (
            "writing-options.ipv6.38",
            &["2001:db8::/32"],
            &["2001:db8:1::/48"],
            0x20010db80001ffffffffffffffffffff,
            AddressConstraint::Excluding,
        ),
        (
            "writing-options.ipv6.40",
            &["2001:db8::/32"],
            &["2001:db8:1::/48"],
            0x20010db9000000000000000000000000,
            AddressConstraint::Within,
        ),
        (
            "writing-options.ipv6.41",
            &["2001:db8::/32"],
            &["::/0"],
            0x20010db8000000000000000000000001,
            AddressConstraint::Excluding,
        ),
        (
            "writing-options.ipv6.42",
            &["2001:db8::/32"],
            &["::/0"],
            0x00000000000000000000000000000001,
            AddressConstraint::Within,
        ),
        (
            "writing-options.ipv6.56",
            &["2001:db8::/32"],
            &[],
            0x00000000000000000000000000000001,
            AddressConstraint::Within,
        ),
    ];
    for &(id, within, excluding, bits, constraint) in ipv6 {
        let mut builder = Ipv6AddressFormat::builder().within(&networks(within, v6));
        if !excluding.is_empty() {
            builder = builder.excluding(&networks(excluding, v6));
        }
        let format = builder.build().unwrap();
        let address = Ipv6Addr::from(bits);
        let mut sink = b"kept".to_vec();
        let wrote = format.write(&mut sink, address).unwrap_err();
        assert!(
            matches!(wrote, AddressParserError::Constraint { constraint: c, .. } if c == constraint),
            "{id}: {wrote:?}"
        );
        assert_eq!(format.write_parts(&mut sink, bits), Err(wrote), "{id}");
        assert_eq!(format.read(&address.to_string()), Err(wrote), "{id}");
        assert!(
            !format.is_writable(address) && !format.is_writable_parts(bits),
            "{id}"
        );
        assert_eq!(sink, b"kept", "{id}");
    }
    type Case<'a, B> = (
        &'a str,
        Option<u8>,
        Option<u8>,
        &'a [&'a str],
        &'a [&'a str],
        B,
        u8,
        &'a str,
    );
    let cidr4: &[Case<u32>] = &[
        (
            "writing-options.cidr4-network.30",
            Some(8),
            Some(8),
            &[],
            &[],
            0x0a000000,
            7,
            "Bound { constraint: MinPrefix, bound: 8 }",
        ),
        (
            "writing-options.cidr4-network.32",
            Some(8),
            Some(8),
            &[],
            &[],
            0x0a000000,
            9,
            "Bound { constraint: MaxPrefix, bound: 8 }",
        ),
        (
            "writing-options.cidr4-network.82",
            None,
            None,
            &["10.0.0.0/8", "192.0.2.0/24"],
            &["10.255.0.0/16"],
            0x0aff0100,
            24,
            "Constraint { constraint: Excluding }",
        ),
        (
            "writing-options.cidr4-network.84",
            None,
            None,
            &["10.0.0.0/8", "192.0.2.0/24"],
            &["10.255.0.0/16"],
            0x0b000000,
            8,
            "Constraint { constraint: Within }",
        ),
        (
            "writing-options.cidr4-network.85",
            None,
            None,
            &["10.0.0.0/8", "192.0.2.0/24"],
            &["10.255.0.0/16"],
            0x0a000000,
            8,
            "Constraint { constraint: Excluding }",
        ),
        (
            "writing-options.cidr4-network.93",
            None,
            None,
            &["10.0.0.0/8"],
            &[],
            0xc0000200,
            24,
            "Constraint { constraint: Within }",
        ),
        (
            "writing-options.cidr4-network.94",
            Some(25),
            None,
            &[],
            &[],
            0x0a000001,
            24,
            "HostBits",
        ),
        (
            "writing-options.cidr4-network.95",
            Some(25),
            None,
            &["192.0.2.0/24"],
            &[],
            0x0a000000,
            24,
            "Bound { constraint: MinPrefix, bound: 25 }",
        ),
        (
            "writing-options.cidr4-network.96",
            None,
            Some(8),
            &["192.0.2.0/24"],
            &[],
            0x0a000000,
            24,
            "Bound { constraint: MaxPrefix, bound: 8 }",
        ),
        (
            "writing-options.cidr4-network.97",
            None,
            None,
            &["192.0.2.0/24"],
            &["10.0.0.0/24"],
            0x0a000000,
            24,
            "Constraint { constraint: Within }",
        ),
        (
            "writing-options.cidr4-network.98",
            None,
            Some(8),
            &[],
            &["10.0.0.0/24"],
            0x0a000000,
            24,
            "Bound { constraint: MaxPrefix, bound: 8 }",
        ),
        (
            "writing-options.cidr4-network.99",
            None,
            None,
            &[],
            &["10.0.0.0/8"],
            0x0a000001,
            24,
            "HostBits",
        ),
    ];
    for &(id, min, max, within, excluding, bits, length, error) in cidr4 {
        let mut builder = Ipv4NetworkFormat::builder();
        if let Some(min) = min {
            builder = builder.min_prefix(min);
        }
        if let Some(max) = max {
            builder = builder.max_prefix(max);
        }
        if !within.is_empty() {
            builder = builder.within(&networks(within, v4));
        }
        if !excluding.is_empty() {
            builder = builder.excluding(&networks(excluding, v4));
        }
        let format = builder.build().unwrap();
        let network = Ipv4Network::new(Ipv4Addr::from(bits), length).unwrap();
        let mut sink = String::from("kept");
        let wrote = format.write(&mut sink, network).unwrap_err();
        assert!(format!("{wrote:?}").starts_with(error), "{id}: {wrote:?}");
        assert_eq!(
            format.write_parts(&mut sink, bits, length),
            Err(wrote),
            "{id}"
        );
        assert_eq!(
            format.write_str(&mut sink, &network.to_string()),
            Err(wrote),
            "{id}"
        );
        assert_eq!(format.read(&network.to_string()), Err(wrote), "{id}");
        assert!(
            !format.is_writable(network) && !format.is_writable_parts(bits, length),
            "{id}"
        );
        assert_eq!(sink, "kept", "{id}");
    }
    let cidr6: &[Case<u128>] = &[
        (
            "writing-options.cidr6-network.16",
            Some(32),
            Some(48),
            &[],
            &[],
            0x20010db8000000000000000000000000,
            31,
            "Bound { constraint: MinPrefix, bound: 32 }",
        ),
        (
            "writing-options.cidr6-network.19",
            Some(32),
            Some(48),
            &[],
            &[],
            0x20010db8000000000000000000000000,
            49,
            "Bound { constraint: MaxPrefix, bound: 48 }",
        ),
        (
            "writing-options.cidr6-network.58",
            None,
            None,
            &["2001:db8::/32"],
            &["2001:db8:1::/48"],
            0x20010db8000100000000000000000000,
            64,
            "Constraint { constraint: Excluding }",
        ),
        (
            "writing-options.cidr6-network.60",
            None,
            None,
            &["2001:db8::/32"],
            &["2001:db8:1::/48"],
            0x20010db9000000000000000000000000,
            48,
            "Constraint { constraint: Within }",
        ),
        (
            "writing-options.cidr6-network.68",
            None,
            None,
            &["2001:db8::/32"],
            &[],
            0xfe800000000000000000000000000000,
            10,
            "Constraint { constraint: Within }",
        ),
        (
            "writing-options.cidr6-network.69",
            Some(99),
            None,
            &[],
            &[],
            0x20010db8000000000000000000000001,
            48,
            "HostBits",
        ),
        (
            "writing-options.cidr6-network.70",
            Some(99),
            None,
            &["fe80::/10"],
            &[],
            0x20010db8000000000000000000000000,
            48,
            "Bound { constraint: MinPrefix, bound: 99 }",
        ),
        (
            "writing-options.cidr6-network.71",
            None,
            Some(8),
            &["fe80::/10"],
            &[],
            0x20010db8000000000000000000000000,
            48,
            "Bound { constraint: MaxPrefix, bound: 8 }",
        ),
        (
            "writing-options.cidr6-network.72",
            None,
            None,
            &["fe80::/10"],
            &["2001:db8::/48"],
            0x20010db8000000000000000000000000,
            48,
            "Constraint { constraint: Within }",
        ),
        (
            "writing-options.cidr6-network.73",
            None,
            Some(8),
            &[],
            &["2001:db8::/48"],
            0x20010db8000000000000000000000000,
            48,
            "Bound { constraint: MaxPrefix, bound: 8 }",
        ),
        (
            "writing-options.cidr6-network.74",
            None,
            None,
            &[],
            &["2001:db8::/32"],
            0x20010db8000000000000000000000001,
            48,
            "HostBits",
        ),
    ];
    for &(id, min, max, within, excluding, bits, length, error) in cidr6 {
        let mut builder = Ipv6NetworkFormat::builder();
        if let Some(min) = min {
            builder = builder.min_prefix(min);
        }
        if let Some(max) = max {
            builder = builder.max_prefix(max);
        }
        if !within.is_empty() {
            builder = builder.within(&networks(within, v6));
        }
        if !excluding.is_empty() {
            builder = builder.excluding(&networks(excluding, v6));
        }
        let format = builder.build().unwrap();
        let network = Ipv6Network::new(Ipv6Addr::from(bits), length).unwrap();
        let mut sink = b"kept".to_vec();
        let wrote = format.write(&mut sink, network).unwrap_err();
        assert!(format!("{wrote:?}").starts_with(error), "{id}: {wrote:?}");
        assert_eq!(
            format.write_parts(&mut sink, bits, length),
            Err(wrote),
            "{id}"
        );
        assert_eq!(format.read(&network.to_string()), Err(wrote), "{id}");
        assert!(
            !format.is_writable(network) && !format.is_writable_parts(bits, length),
            "{id}"
        );
        assert_eq!(sink, b"kept", "{id}");
    }
}

/// A write of a text given as a slice of a larger one answers as the read of the same slice, its
/// index counted from the slice's start, and a refused write writes nothing. The larger text holds
/// a character beyond U+FFFF, so that a slice's start is not a code point's count of the larger.
#[test]
fn a_write_of_a_slice_answers_as_the_read_of_the_same_slice() {
    let larger =
        "\u{10000}1.2.3.4/8 10.0.0.1 2001:db8::/32 1.2.3.256 ::\u{10000} 00-00-5E-00-53-01/";
    let within = Ipv4AddressFormat::builder()
        .within(&[v4("10.0.0.0/8")])
        .build()
        .unwrap();
    let bounded = Ipv6NetworkFormat::builder().min_prefix(16).build().unwrap();
    let mut asked = [0usize; 2];
    for start in (0..=larger.len()).filter(|&at| larger.is_char_boundary(at)) {
        for end in (start..=larger.len()).filter(|&at| larger.is_char_boundary(at)) {
            let slice = &larger[start..end];
            let octets = &larger.as_bytes()[start..end];
            macro_rules! alike {
                ($($format:expr),+) => {$(
                    let mut sink = String::from("kept");
                    let wrote = $format.write_str(&mut sink, slice);
                    assert_eq!(wrote, $format.read(slice).map(|_| ()), "{slice:?}");
                    assert_eq!(wrote, $format.read(octets).map(|_| ()), "{slice:?}");
                    assert_eq!($format.is_writable_str(slice), wrote.is_ok(), "{slice:?}");
                    if wrote.is_ok() {
                        assert_eq!(sink, format!("kept{slice}"));
                        asked[0] += 1;
                    } else {
                        assert_eq!(sink, "kept");
                        asked[1] += 1;
                    }
                )+};
            }
            alike!(
                Ipv4AddressFormat::STANDARD,
                within,
                Ipv6AddressFormat::STANDARD,
                Ipv4NetworkFormat::STANDARD,
                Ipv6NetworkFormat::STANDARD,
                bounded,
                EuiFormat::STANDARD
            );
        }
    }
    // The slices written and refused, which a change to the larger text has to keep.
    assert_eq!(asked, [33, 15913]);
}

/// An index is of octets from the start of the text given, past a character beyond U+FFFF and
/// past octets of no character: the network's slash is looked for at the end of each text, which
/// is its count of octets and not of code points.
#[test]
fn an_index_counts_the_octets_of_a_character_beyond_u_ffff() {
    let syntax =
        |reason: &str, index: usize| format!("Err(Syntax {{ reason: {reason}, index: {index} }})");
    for (text, ipv4, ipv6, network, eui) in [
        (
            "1.2.3.\u{10000}".as_bytes(),
            ("UnexpectedCharacter", 6),
            ("GroupCount", 1),
            ("Slash", 10),
            ("Digit", 1),
        ),
        (
            b"1.2.\xff.4",
            ("UnexpectedCharacter", 4),
            ("GroupCount", 1),
            ("Slash", 7),
            ("Digit", 1),
        ),
        (
            b"1.2.3.4\xf0\x90\x80",
            ("UnexpectedCharacter", 7),
            ("GroupCount", 1),
            ("Slash", 10),
            ("Digit", 1),
        ),
        (
            "2001:db8::/\u{10000}".as_bytes(),
            ("OctetAbove255", 3),
            ("UnexpectedCharacter", 10),
            ("PrefixLength", 11),
            ("Separator", 2),
        ),
        (
            "00-00-5E-00-53-\u{10000}".as_bytes(),
            ("LeadingZero", 1),
            ("UnexpectedCharacter", 2),
            ("Slash", 19),
            ("Digit", 15),
        ),
    ] {
        let said = |answer: String, (reason, index): (&str, usize)| {
            assert_eq!(answer, syntax(reason, index), "{text:?}");
        };
        said(
            format!("{:?}", Ipv4AddressFormat::STANDARD.read(text)),
            ipv4,
        );
        said(
            format!("{:?}", Ipv6AddressFormat::STANDARD.read(text)),
            ipv6,
        );
        said(
            format!("{:?}", Ipv4NetworkFormat::STANDARD.read(text)),
            network,
        );
        said(
            format!("{:?}", Ipv6NetworkFormat::STANDARD.read(text)),
            network,
        );
        said(format!("{:?}", EuiFormat::STANDARD.read_u64(text)), eui);
    }
}

/// A write is handed values the caller made: the zero and the greatest of each, a prefix length of
/// every byte, and the formats of no option. Each is answered, none panics, and what is refused
/// writes nothing.
#[test]
fn a_write_of_any_value_the_caller_makes_is_answered() {
    assert_eq!(Ipv4AddressFormat::default(), Ipv4AddressFormat::STANDARD);
    assert_eq!(Ipv6AddressFormat::default(), Ipv6AddressFormat::STANDARD);
    assert_eq!(Ipv4NetworkFormat::default(), Ipv4NetworkFormat::STANDARD);
    assert_eq!(Ipv6NetworkFormat::default(), Ipv6NetworkFormat::STANDARD);
    assert_eq!(EuiFormat::default(), EuiFormat::STANDARD);
    let mut sink = String::new();
    for bits in [0, 1, u32::MAX] {
        Ipv4AddressFormat::default()
            .write_parts(&mut sink, bits)
            .unwrap();
        for length in 0..=u8::MAX {
            let mut written = String::from("kept");
            let wrote = Ipv4NetworkFormat::default().write_parts(&mut written, bits, length);
            let zero = length <= 32 && u64::from(bits) & ((1u64 << (32 - length)) - 1) == 0;
            assert_eq!(wrote.is_ok(), length <= 32 && zero, "{bits} {length}");
            if let Err(error) = wrote {
                assert_eq!(written, "kept");
                if length <= 32 {
                    assert!(matches!(error, NetworkParserError::HostBits { .. }));
                } else {
                    assert_eq!(error, unwritable_network());
                }
            }
        }
    }
    for bits in [0, 1, u128::MAX] {
        Ipv6AddressFormat::default()
            .write_parts(&mut sink, bits)
            .unwrap();
        for length in 0..=u8::MAX {
            let mut written = b"kept".to_vec();
            let wrote = Ipv6NetworkFormat::default().write_parts(&mut written, bits, length);
            let zero = length == 0 && bits == 0
                || (1..=128).contains(&length) && bits & (u128::MAX >> (length - 1) >> 1) == 0;
            assert_eq!(wrote.is_ok(), zero, "{bits} {length}");
            assert_eq!(
                Ipv6NetworkFormat::default().is_writable_parts(bits, length),
                zero
            );
            if wrote.is_err() {
                assert_eq!(written, b"kept");
            }
        }
    }
    assert_eq!(
        sink,
        "0.0.0.00.0.0.1255.255.255.255::::1ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    );
    for number in [0, 1, (1 << 48) - 1, 1 << 48, u64::MAX] {
        let mut written = String::from("kept");
        let wrote = EuiFormat::default().write_parts(&mut written, number);
        assert_eq!(wrote.is_ok(), number < 1 << 48);
        assert_eq!(
            EuiFormat::default().is_writable_parts(number),
            wrote.is_ok()
        );
        if wrote.is_err() {
            assert_eq!(written, "kept");
        }
    }
}

/// The reads of the hub's cases added at version 3 of `address-options.json` and
/// `cidr-options.json` that this port's types hold: a network of one address, one written as a
/// dotted quad, and one of a prefix length past the last group's boundary. Each written value is
/// the read's text as the format writes it.
#[test]
fn a_network_of_an_option_is_read_to_its_last_bit() {
    let address = |within: bool, network: &str| {
        let networks = [v6(network)];
        let builder = Ipv6AddressFormat::builder();
        if within {
            builder.within(&networks)
        } else {
            builder.excluding(&networks)
        }
        .build()
        .unwrap()
    };
    for (id, within, network, text, answer) in [
        (
            "address-options.ipv6.57",
            true,
            "2001:db8:1:2:3:4:5:6/128",
            "2001:db8:1:2:3:4:5:6",
            None,
        ),
        (
            "address-options.ipv6.58",
            true,
            "2001:db8:1:2:3:4:5:6/128",
            "2001:db8:1:2:3:4:5:7",
            Some(AddressConstraint::Within),
        ),
        (
            "address-options.ipv6.59",
            false,
            "2001:db8:1:2:3:4:5:6/128",
            "2001:db8:1:2:3:4:5:6",
            Some(AddressConstraint::Excluding),
        ),
        (
            "address-options.ipv6.60",
            false,
            "2001:db8:1:2:3:4:5:6/128",
            "2001:db8:1:2:3:4:5:7",
            None,
        ),
        (
            "address-options.ipv6.61",
            true,
            "64:ff9b::1.2.3.0/120",
            "64:ff9b::1.2.3.4",
            None,
        ),
        (
            "address-options.ipv6.62",
            true,
            "64:ff9b::1.2.3.0/120",
            "64:ff9b::1.2.4.4",
            Some(AddressConstraint::Within),
        ),
    ] {
        let format = address(within, network);
        let read = format.read(text);
        match answer {
            None => {
                let mut written = String::new();
                format.write(&mut written, read.unwrap()).unwrap();
                assert_eq!(written, text.replace("1.2.3.4", "102:304"), "{id}");
            }
            Some(constraint) => assert!(
                matches!(read, Err(AddressParserError::Constraint { constraint: c, .. }) if c == constraint),
                "{id}"
            ),
        }
    }
    let network = |within: bool| {
        let networks = [v6("2001:db8:1:2:3:4:5:8000/113")];
        let builder = Ipv6NetworkFormat::builder();
        if within {
            builder.within(&networks)
        } else {
            builder.excluding(&networks)
        }
        .build()
        .unwrap()
    };
    for (id, within, text, refused) in [
        (
            "cidr-options.v6.41",
            true,
            "2001:db8:1:2:3:4:5:8000/120",
            None,
        ),
        (
            "cidr-options.v6.42",
            true,
            "2001:db8:1:2:3:4:5:4/126",
            Some("Constraint { constraint: Within }"),
        ),
        (
            "cidr-options.v6.43",
            false,
            "2001:db8:1:2:3:4:5:8000/120",
            Some("Constraint { constraint: Excluding }"),
        ),
        (
            "cidr-options.v6.44",
            false,
            "2001:db8:1:2:3:4:5:4/126",
            None,
        ),
    ] {
        let read = network(within).read(text);
        match refused {
            None => {
                let mut written = String::new();
                network(within).write(&mut written, read.unwrap()).unwrap();
                assert_eq!(written, text, "{id}");
            }
            Some(error) => assert_eq!(format!("{:?}", read.unwrap_err()), error, "{id}"),
        }
    }
}

/// A write of a host and port judges the options in the read's order: `refuse_idn`,
/// `refuse_no_port`, `min_port` and then `max_port`. Each is a case of the hub's
/// `writing-options.json` whose value two options or more refuse; each writes nothing, by value
/// and by parts, and answers as the read of the value's text, a reason with no index by value.
#[test]
fn a_write_of_a_host_and_port_judges_the_options_in_the_order_of_the_read() {
    type Case<'a> = (
        &'a str,
        bool,
        bool,
        Option<u16>,
        Option<u16>,
        &'a str,
        &'a str,
    );
    let cases: &[Case] = &[
        (
            "writing-options.host-port.31",
            false,
            false,
            Some(80),
            Some(80),
            "example.com:79",
            "Bound { constraint: MinPort, bound: 80 }",
        ),
        (
            "writing-options.host-port.33",
            false,
            false,
            Some(80),
            Some(80),
            "example.com:81",
            "Bound { constraint: MaxPort, bound: 80 }",
        ),
        (
            "writing-options.host-port.43",
            false,
            false,
            Some(1024),
            Some(8080),
            "example.com:80",
            "Bound { constraint: MinPort, bound: 1024 }",
        ),
        (
            "writing-options.host-port.46",
            false,
            false,
            Some(1024),
            Some(8080),
            "example.com:9000",
            "Bound { constraint: MaxPort, bound: 8080 }",
        ),
        (
            "writing-options.host-port.47",
            false,
            false,
            Some(1024),
            Some(8080),
            "192.0.2.1:1023",
            "Bound { constraint: MinPort, bound: 1024 }",
        ),
        (
            "writing-options.host-port.48",
            false,
            false,
            Some(1024),
            Some(8080),
            "192.0.2.1:8081",
            "Bound { constraint: MaxPort, bound: 8080 }",
        ),
        (
            "writing-options.host-port.49",
            false,
            false,
            Some(1024),
            Some(8080),
            "[2001:db8::1]:1023",
            "Bound { constraint: MinPort, bound: 1024 }",
        ),
        (
            "writing-options.host-port.51",
            true,
            true,
            None,
            None,
            "b\u{fc}cher.example",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
        (
            "writing-options.host-port.52",
            true,
            true,
            None,
            None,
            "example.com",
            "Syntax { reason: MissingPort, index: Some(11) }",
        ),
        (
            "writing-options.host-port.53",
            true,
            true,
            None,
            None,
            "b\u{fc}cher.example:80",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
        (
            "writing-options.host-port.54",
            true,
            false,
            Some(1024),
            None,
            "b\u{fc}cher.example:80",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
        (
            "writing-options.host-port.55",
            true,
            false,
            Some(1024),
            None,
            "example.com:80",
            "Bound { constraint: MinPort, bound: 1024 }",
        ),
        (
            "writing-options.host-port.56",
            true,
            false,
            Some(1024),
            None,
            "b\u{fc}cher.example",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
        (
            "writing-options.host-port.57",
            false,
            true,
            None,
            Some(1023),
            "example.com",
            "Syntax { reason: MissingPort, index: Some(11) }",
        ),
        (
            "writing-options.host-port.58",
            false,
            true,
            None,
            Some(1023),
            "example.com:1024",
            "Bound { constraint: MaxPort, bound: 1023 }",
        ),
        (
            "writing-options.host-port.60",
            true,
            true,
            Some(1024),
            Some(8080),
            "b\u{fc}cher.example",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
        (
            "writing-options.host-port.61",
            true,
            true,
            Some(1024),
            Some(8080),
            "example.com",
            "Syntax { reason: MissingPort, index: Some(11) }",
        ),
        (
            "writing-options.host-port.62",
            true,
            true,
            Some(1024),
            Some(8080),
            "example.com:80",
            "Bound { constraint: MinPort, bound: 1024 }",
        ),
        (
            "writing-options.host-port.63",
            true,
            true,
            Some(1024),
            Some(8080),
            "example.com:9000",
            "Bound { constraint: MaxPort, bound: 8080 }",
        ),
        (
            "writing-options.host-port.65",
            true,
            true,
            Some(1024),
            Some(8080),
            "b\u{fc}cher.example:9000",
            "Syntax { reason: Host(InternationalizedLabel), index: Some(0) }",
        ),
    ];
    for &(id, idn, no_port, min, max, text, error) in cases {
        let mut builder = HostPortFormat::builder()
            .refuse_idn(idn)
            .refuse_no_port(no_port);
        if let Some(min) = min {
            builder = builder.min_port(min);
        }
        if let Some(max) = max {
            builder = builder.max_port(max);
        }
        let format = builder.build().unwrap();
        let value = HostPortFormat::STANDARD.read(text).unwrap();
        let mut sink = String::from("kept");
        // Each text here is the one the write would append, so the write is refused as its read.
        assert_eq!(value.to_string(), text, "{id}");
        let wrote = kept(
            |sink| format.write(sink, &value),
            format.read(text).map(|_| ()),
        )
        .unwrap_err();
        assert_eq!(format!("{wrote:?}"), error, "{id}");
        // A name's text given as parts is judged as a text, and its U-labels are the text written,
        // so its refusal is the same, index and all.
        let parts = parts_of(value.host());
        let by_parts = format.write_parts(&mut sink, parts, value.port());
        assert_eq!(by_parts, Err(wrote), "{id}");
        assert_eq!(
            format.write_str(&mut sink, text),
            format.read(text).map(|_| ()),
            "{id}"
        );
        assert!(!format.is_writable(&value), "{id}");
        assert!(!format.is_writable_parts(parts, value.port()), "{id}");
        assert_eq!(sink, "kept", "{id}");
    }
}

/// The four options that narrow a read refuse as syntax, each at its place in the reasons' order:
/// the edges of the hub's `choice-host-name`, `host-port-options` and `reference-options`, beside
/// the format without the option, which reads the text or refuses it for what it is.
#[test]
fn the_four_options_refuse_as_syntax_in_the_order_of_the_reasons() {
    fn shown<T, E: core::fmt::Debug>(answer: Result<T, E>) -> String {
        answer.map_or_else(|e| format!("{e:?}"), |_| "read".to_owned())
    }
    let long_one = format!("{}\u{e9}.example", "a".repeat(58));
    let long_too = "\u{e9}".repeat(60);
    let too_long_name = format!("{}.b\u{fc}cher", vec!["a".repeat(63); 4].join("."));
    let idn = HostNameFormat::builder().refuse_idn(true).build().unwrap();
    let mut wrong = Vec::new();
    let name_cases: &[(&[u8], &str, &str)] = &[
        (
            b"xn--a.example",
            "CharacterNotPermitted, index: Some(0)",
            "InternationalizedLabel, index: Some(0)",
        ),
        (
            "B\u{dc}CHER.example".as_bytes(),
            "CharacterNotPermitted, index: Some(1)",
            "InternationalizedLabel, index: Some(0)",
        ),
        (
            b"XN--BCHER-KVA.example",
            "read",
            "InternationalizedLabel, index: Some(0)",
        ),
        (
            b"a.xN--bcher-kva",
            "read",
            "InternationalizedLabel, index: Some(2)",
        ),
        (
            long_one.as_bytes(),
            "LabelTooLong, index: Some(0)",
            "InternationalizedLabel, index: Some(0)",
        ),
        (
            long_too.as_bytes(),
            "LabelTooLong, index: Some(0)",
            "LabelTooLong, index: Some(0)",
        ),
        (
            b"ab--c.example",
            "ReservedHyphens, index: Some(2)",
            "ReservedHyphens, index: Some(2)",
        ),
        (
            "b\u{fc}cher.example.".as_bytes(),
            "TrailingDot, index: Some(15)",
            "TrailingDot, index: Some(15)",
        ),
        (
            "b\u{fc}cher%41".as_bytes(),
            "PercentEncoded, index: Some(7)",
            "PercentEncoded, index: Some(7)",
        ),
        (
            "b\u{fc}cher..a".as_bytes(),
            "EmptyLabel, index: Some(8)",
            "InternationalizedLabel, index: Some(0)",
        ),
        (
            b"a_b..c",
            "LabelCharacter, index: Some(1)",
            "LabelCharacter, index: Some(1)",
        ),
        (
            "a..b\u{fc}cher".as_bytes(),
            "EmptyLabel, index: Some(2)",
            "EmptyLabel, index: Some(2)",
        ),
        (
            "a.b\u{fc}cher.1".as_bytes(),
            "LastLabelDigit, index: Some(10)",
            "InternationalizedLabel, index: Some(2)",
        ),
        (
            b"a.b\xff",
            "CharacterNotPermitted, index: Some(3)",
            "InternationalizedLabel, index: Some(2)",
        ),
        (
            b"a.\xed\xa0\x80b",
            "CharacterNotPermitted, index: Some(2)",
            "InternationalizedLabel, index: Some(2)",
        ),
        (
            too_long_name.as_bytes(),
            "NameTooLong, index: None",
            "InternationalizedLabel, index: Some(256)",
        ),
        (b"example.com", "read", "read"),
    ];
    for &(text, without, with) in name_cases {
        let said = |answer: String| answer.replace("Syntax { reason: ", "").replace(" }", "");
        let got = (
            said(shown(HostNameFormat::STANDARD.read(text))),
            said(shown(idn.read(text))),
        );
        if got != (without.to_owned(), with.to_owned()) {
            wrong.push(format!("{:?}: {got:?}", String::from_utf8_lossy(text)));
        }
    }
    // A host and port: the delimiters, then the host, read under refuse_idn, then a port's absence,
    // then its characters and its value.
    let ports = |idn: bool, no_port: bool| {
        HostPortFormat::builder()
            .refuse_idn(idn)
            .refuse_no_port(no_port)
            .max_port(1000)
            .build()
            .unwrap()
    };
    let port_cases: &[(&str, bool, bool, &str)] = &[
        (
            "b\u{fc}cher.example:80",
            true,
            false,
            "Host(InternationalizedLabel), index: Some(0)",
        ),
        (
            "a.b\u{fc}cher:x",
            true,
            false,
            "Host(InternationalizedLabel), index: Some(2)",
        ),
        ("a.b\u{fc}cher:x", false, false, "Port, index: Some(10)"),
        (
            "b\u{fc}cher::",
            true,
            true,
            "UnbracketedIpv6, index: Some(8)",
        ),
        (
            "b\u{fc}cher",
            true,
            true,
            "Host(InternationalizedLabel), index: Some(0)",
        ),
        ("a b", false, true, "Host(LabelCharacter), index: Some(1)"),
        ("[::1]:80", true, true, "read"),
        ("192.0.2.1:80", true, true, "read"),
        ("example.com", false, true, "MissingPort, index: Some(11)"),
        ("example.com:", false, true, "MissingPort, index: Some(12)"),
        ("example.com:x", false, true, "Port, index: Some(12)"),
        (
            "example.com:99999",
            false,
            true,
            "PortRange, index: Some(12)",
        ),
        ("[::1]", false, true, "MissingPort, index: Some(5)"),
        ("[::1]:", false, true, "MissingPort, index: Some(6)"),
        ("[::1", false, true, "UnclosedIpLiteral, index: Some(0)"),
        (
            "example.com:2000",
            false,
            true,
            "Bound { constraint: MaxPort, bound: 1000",
        ),
        ("example.com", false, false, "read"),
    ];
    for &(text, idn, no_port, error) in port_cases {
        let answer = shown(ports(idn, no_port).read(text));
        let said = answer.replace("Syntax { reason: ", "").replace(" }", "");
        if said != error {
            wrong.push(format!("{text:?}: {said:?}"));
        }
    }
    // The host's refusal under refuse_idn is held as the reason HOST carries.
    assert!(matches!(
        ports(true, false).read("a.xn--bcher-kva:80"),
        Err(HostPortParserError::Syntax {
            reason: HostPortReason::Host(HostReason::InternationalizedLabel),
            index: Some(2),
            ..
        })
    ));
    assert_eq!(
        HostPortReason::Host(HostReason::InternationalizedLabel).code(),
        "HOST"
    );
    assert_eq!(HostPortReason::MissingPort.code(), "MISSING_PORT");
    // A reference: NON_ASCII of the URI grammar first, then a scheme's absence, before every
    // component; a fragment after every fault before its `#`, and before every fault after it.
    let reference = |grammar, relative: bool, fragment: bool, schemes: bool| {
        let mut builder = IriFormat::builder()
            .grammar(grammar)
            .refuse_relative(relative)
            .refuse_fragment(fragment);
        if schemes {
            builder = builder.schemes(&["s"]);
        }
        builder.build().unwrap()
    };
    let iri = IriGrammar::Iri;
    let uri = IriGrammar::Uri;
    // A text, the grammar, `refuse_relative`, `refuse_fragment`, whether `schemes` is set, and
    // the answer.
    type Case<'a> = (&'a [u8], IriGrammar, bool, bool, bool, &'a str);
    let reference_cases: &[Case] = &[
        (b"a", iri, true, false, false, "MissingScheme, index: 0"),
        (
            b"//example.com/",
            iri,
            true,
            false,
            false,
            "MissingScheme, index: 0",
        ),
        (b"", iri, true, false, false, "MissingScheme, index: 0"),
        (
            b"ht tp://x",
            iri,
            true,
            false,
            false,
            "MissingScheme, index: 0",
        ),
        (
            b"ht tp://x",
            iri,
            false,
            false,
            false,
            "ColonInFirstSegment, index: 5",
        ),
        (
            "\u{e9}".as_bytes(),
            uri,
            true,
            false,
            false,
            "NonAscii, index: 0",
        ),
        (
            "\u{e9}".as_bytes(),
            iri,
            true,
            false,
            false,
            "MissingScheme, index: 0",
        ),
        (b"#f", iri, true, true, false, "MissingScheme, index: 0"),
        (b"#f", iri, false, true, true, "Fragment, index: 0"),
        (
            b"#f",
            iri,
            false,
            false,
            true,
            "Constraint { constraint: Schemes, scheme_end: None",
        ),
        (b"s:a#b", iri, true, true, false, "Fragment, index: 3"),
        (b"s:a#", iri, false, true, false, "Fragment, index: 3"),
        (b"s:a##", iri, false, true, false, "Fragment, index: 3"),
        (b"s:?q#f", iri, false, true, false, "Fragment, index: 4"),
        (b"s:a b#", iri, false, true, false, "Character, index: 3"),
        (b"s:?a b#", iri, false, true, false, "Character, index: 4"),
        (b"s:a#a b", iri, false, true, false, "Fragment, index: 3"),
        (
            "s:#\u{e9}".as_bytes(),
            uri,
            false,
            true,
            false,
            "NonAscii, index: 3",
        ),
        (
            "s:#\u{e9}".as_bytes(),
            iri,
            false,
            true,
            false,
            "Fragment, index: 2",
        ),
        (b"s:a#\xbf", iri, false, true, false, "Fragment, index: 3"),
        (
            b"s:a#\xbf",
            iri,
            false,
            false,
            false,
            "NotUcschar, index: 4",
        ),
        (b"s:a", iri, true, true, true, "read"),
    ];
    for &(text, grammar, relative, fragment, schemes, error) in reference_cases {
        let answer = shown(reference(grammar, relative, fragment, schemes).read(text));
        let said = answer.replace("Syntax { reason: ", "").replace(" }", "");
        if said != error {
            wrong.push(format!("{:?}: {said:?}", String::from_utf8_lossy(text)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // A length is judged before them.
    let short = IriFormat::builder()
        .refuse_fragment(true)
        .max_length(2)
        .build()
        .unwrap();
    assert!(matches!(
        short.read("s:a#f"),
        Err(IriParserError::Length {
            constraint: IriConstraint::MaxLength,
            ..
        })
    ));
}

/// A write of a value, and of a host and port's parts, refused for a reason a read gives, is
/// refused as the read of the text it would have appended: the same reason, the same index into
/// that text, and the same cause. The index and the text are a pair: under `refuse_idn` it is the
/// start of a label of that text that the option refuses, and under `refuse_no_port` its length.
/// No case of the suite compares a write's index, so this holds it.
#[test]
fn a_write_of_a_value_is_refused_as_the_read_of_the_text_it_would_have_written() {
    let names = [
        "b\u{fc}cher.example",
        "XN--BCHER-KVA.example",
        "a.b\u{fc}cher.example",
        "a.Xn--Bcher-Kva.example",
        "Ab.c.xn--bcher-kva.b\u{fc}cher",
        "\u{e9}.\u{e9}",
        "EXAMPLE.com",
        "a",
    ];
    let ascii = HostNameFormat::builder().refuse_idn(true).build().unwrap();
    let mut refused = 0;
    for text in names {
        let name: HostName = text.parse().unwrap();
        let mut written = String::new();
        HostNameFormat::STANDARD.write(&mut written, &name).unwrap();
        let wrote = kept(
            |sink| ascii.write(sink, &name),
            ascii.read(written.as_str()).map(|_| ()),
        );
        if let Err(HostNameParserError::Syntax { reason, index, .. }) = wrote {
            assert_eq!(reason, HostNameReason::InternationalizedLabel, "{text}");
            let at = index.expect("the write names the label's place");
            assert!(at == 0 || written.as_bytes()[at - 1] == b'.', "{text}");
            let label = written[at..].split('.').next().unwrap();
            assert!(
                !label.is_ascii() || label.to_ascii_lowercase().starts_with("xn--"),
                "{text}"
            );
            assert!(
                written[..at].split('.').all(str::is_ascii),
                "{text}: an earlier label"
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 6);
    let hosts = [
        "b\u{fc}cher.example",
        "b\u{fc}cher.example:",
        "b\u{fc}cher.example:80",
        "a.XN--BCHER-KVA.example:80",
        "a.b\u{fc}cher.example",
        "EXAMPLE.com",
        "example.com:",
        "example.com:80",
        "1.2.3.4",
        "1.2.3.4:",
        "[::1]",
        "[2001:DB8::1]:",
        "[2001:db8::1]:443",
    ];
    let mut refused = [0; 2];
    for (idn, no_port) in [(true, false), (false, true), (true, true)] {
        let format = HostPortFormat::builder()
            .refuse_idn(idn)
            .refuse_no_port(no_port)
            .build()
            .unwrap();
        for text in hosts {
            let value: HostPort = text.parse().unwrap();
            let mut written = String::new();
            HostPortFormat::STANDARD
                .write(&mut written, &value)
                .unwrap();
            let read = format.read(written.as_str()).map(|_| ());
            let wrote = kept(|sink| format.write(sink, &value), read);
            // A name's text given as parts is its U-labels, and written as given.
            let parts = parts_of(value.host());
            let mut by_parts_written = String::new();
            HostPortFormat::STANDARD
                .write_parts(&mut by_parts_written, parts, value.port())
                .unwrap();
            assert_eq!(by_parts_written, written, "{text}");
            assert_eq!(
                kept(|sink| format.write_parts(sink, parts, value.port()), read),
                wrote,
                "{text}"
            );
            match wrote {
                Ok(()) => {}
                Err(HostPortParserError::Syntax {
                    reason: HostPortReason::Host(HostReason::InternationalizedLabel),
                    index,
                    ..
                }) => {
                    let at = index.expect("the write names the label's place");
                    let label = written[at..].split(['.', ':']).next().unwrap();
                    assert!(at == 0 || written.as_bytes()[at - 1] == b'.', "{text}");
                    assert!(!label.is_ascii(), "{text}");
                    refused[0] += 1;
                }
                Err(HostPortParserError::Syntax {
                    reason: HostPortReason::MissingPort,
                    index,
                    ..
                }) => {
                    assert_eq!(index, Some(written.len()), "{text}");
                    assert!(!written.ends_with(':'), "{text}");
                    refused[1] += 1;
                }
                Err(other) => panic!("{text}: {other:?}"),
            }
        }
    }
    // Five hosts are internationalized names, under two formats; nine have no port, six of them
    // no such name.
    assert_eq!(refused, [10, 15]);
}
