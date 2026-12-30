//! What a read allocates, counted by an allocator of the test's own. The count is of the calling
//! thread, so no other test of the process is in it.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use unicode_normalization::{IsNormalized, is_nfc_quick};

use ltr8_internet::{
    EuiFormat, HostFormat, HostNameFormat, HostParts, HostPortFormat, Ipv4AddressFormat,
    Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat, Ipv6Network, Ipv6NetworkFormat, IriFormat,
    IriGrammar, MailboxFormat, UriTemplateFormat, Value, decode_punycode, encode_punycode,
};

thread_local! {
    /// The allocations, reallocations and bytes asked for, of this thread.
    static COUNT: Cell<(usize, usize, usize)> = const { Cell::new((0, 0, 0)) };
}

struct Counting;

fn add(allocations: usize, reallocations: usize, bytes: usize) {
    // A thread that is being torn down has no count, and is not one of the test's.
    let _ = COUNT.try_with(|count| {
        let (a, r, b) = count.get();
        count.set((a + allocations, r + reallocations, b + bytes));
    });
}

// SAFETY: every call is the system allocator's, and the count is of a `Cell` of the thread.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        add(1, 0, layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        add(0, 1, new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        add(1, 0, layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The allocations, reallocations and bytes of a call.
fn counted<T>(call: impl FnOnce() -> T) -> (T, (usize, usize, usize)) {
    COUNT.with(|count| count.set((0, 0, 0)));
    let answer = call();
    (answer, COUNT.with(Cell::get))
}

/// A host name is kept in one allocation of the two forms' octets, and the A-label form alone is
/// kept for a name of ASCII: the one form is the text.
#[test]
fn a_host_name_is_one_allocation_of_the_size_it_keeps() {
    // `example.com` is kept once, as its ASCII, 11 octets.
    let (name, count) = counted(|| HostNameFormat::STANDARD.read("Example.COM"));
    assert_eq!(name.unwrap().unicode(), "example.com");
    assert_eq!(count, (1, 0, 11));
    // `xn--bcher-kva.example` is 21 octets and `b\u{fc}cher.example` 15.
    let (name, count) = counted(|| HostNameFormat::STANDARD.read("B\u{fc}cher.example"));
    assert_eq!(name.unwrap().ascii(), "xn--bcher-kva.example");
    assert_eq!(count, (1, 0, 21 + 15));
    // The same name given as its A-label is kept in the same size.
    let (name, count) = counted(|| HostNameFormat::STANDARD.read("xn--bcher-kva.example"));
    assert_eq!(name.unwrap().unicode(), "b\u{fc}cher.example");
    assert_eq!(count, (1, 0, 21 + 15));
    // A host and port keeps its host, and its port is held in the value.
    let (host_port, count) = counted(|| HostPortFormat::STANDARD.read("B\u{fc}cher.example:80"));
    assert_eq!(host_port.unwrap().port(), Some(80));
    assert_eq!(count, (1, 0, 21 + 15));
    // An address of a host is held in the value, and allocates nothing.
    let (_, count) = counted(|| HostPortFormat::STANDARD.read("[2001:db8::1]:80"));
    assert_eq!(count, (0, 0, 0));
    let (_, count) = counted(|| HostPortFormat::STANDARD.read("192.0.2.1"));
    assert_eq!(count, (0, 0, 0));
}

/// A mailbox, a reference and a template keep their text, which is the one allocation of the size
/// of the text; a template keeps the places of its names beside it, each once.
#[test]
fn a_kept_text_is_one_allocation_of_exactly_its_size() {
    let (mailbox, count) = counted(|| MailboxFormat::STANDARD.read("a@example.com"));
    assert_eq!(mailbox.unwrap().domain(), "example.com");
    assert_eq!(count, (1, 0, 13));
    let (iri, count) = counted(|| IriFormat::new(IriGrammar::Uri).read("http://a/b?c#d"));
    assert_eq!(iri.unwrap().path(), "/b");
    assert_eq!(count, (1, 0, 14));
    let (iri, count) = counted(|| IriFormat::STANDARD.read("//h/\u{e9}"));
    assert_eq!(iri.unwrap().host(), Some("h"));
    assert_eq!(count, (1, 0, 6));
    // The text, and no name: no allocation for the places.
    let (template, count) = counted(|| UriTemplateFormat::STANDARD.read("x"));
    assert_eq!(template.unwrap().variables().count(), 0);
    assert_eq!(count, (1, 0, 1));
    // The text, 3 octets, and the place of 1 name, of 4 octets. The names are counted in one read
    // and their places recorded in room made for them in the next, which is kept as it is.
    let (template, count) = counted(|| UriTemplateFormat::STANDARD.read("{a}"));
    assert_eq!(template.unwrap().variables().count(), 1);
    assert_eq!(count, (2, 0, 3 + 4));
    // 9 octets of text; the places of 3 names, of 4 octets each, held while they are ordered, with
    // their order, of 2 octets each; then 2 places are kept, which is the one allocation more, and
    // the repeat is marked in the places and in no list of its own.
    let (template, count) = counted(|| UriTemplateFormat::STANDARD.read("{a}{b}{a}"));
    assert_eq!(
        template.unwrap().variables().collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(count, (4, 0, 9 + 12 + 6 + 8));
    // No repeat keeps the places that were made, which are as many as the names, as they are, and
    // the order is the one allocation that is not kept.
    let (template, count) = counted(|| UriTemplateFormat::STANDARD.read("{a}{b}"));
    assert_eq!(template.unwrap().variables().count(), 2);
    assert_eq!(count, (3, 0, 6 + 8 + 4));
}

/// A value that a host's own type holds allocates nothing, and so does the question of whether a
/// text is of a format, and so does a refusal.
#[test]
fn what_is_held_in_the_value_or_only_asked_allocates_nothing() {
    let within = Ipv4AddressFormat::builder()
        .within(&[Ipv4Network::parse("10.0.0.0/8").unwrap()])
        .build()
        .unwrap();
    let (_, count) = counted(|| {
        let _ = Ipv4AddressFormat::STANDARD.read("1.2.3.4").unwrap();
        let _ = Ipv6AddressFormat::STANDARD.read("2001:db8::1").unwrap();
        let _ = Ipv4Network::parse("10.0.0.0/8").unwrap();
        let _ = Ipv6Network::parse("::/0").unwrap();
        let _ = Ipv4NetworkFormat::STANDARD.read("10.0.0.0/8").unwrap();
        let _ = Ipv6NetworkFormat::STANDARD.read_value("::/0", |bits, length| (bits, length));
        let _ = EuiFormat::STANDARD.read_u64("00-00-00-00-00-00").unwrap();
        let _ = EuiFormat::STANDARD.read_str("00-00-00-00-00-00").unwrap();
        assert!(within.read("10.1.2.3").is_ok());
        assert!(within.read("11.1.2.3").is_err());
        assert!(!within.is_writable(std::net::Ipv4Addr::LOCALHOST));
        assert!(Ipv4NetworkFormat::STANDARD.read("10.0.0.1/8").is_err());
        assert!(!Ipv4NetworkFormat::STANDARD.is_writable_parts(0, 33));
        assert!(!EuiFormat::STANDARD.is_writable_parts(u64::MAX));
        assert!(EuiFormat::STANDARD.try_read("00").is_none());
    });
    assert_eq!(count, (0, 0, 0));
    let texts = [
        "example.com",
        "B\u{fc}cher.example",
        "xn--bcher-kva.example",
        "\u{5d0}\u{5d1}.example",
        "a@example.com",
        "http://a/b?c#d",
        "{a}{b}{a}{+c,d:3}",
        "[::1]:80",
        "x..y",
        "a@@b",
        "\u{10ffff}",
        "http://[::1",
    ];
    let (_, count) = counted(|| {
        for text in texts {
            let _ = HostNameFormat::STANDARD.is_valid(text);
            let _ = MailboxFormat::STANDARD.is_valid(text);
            let _ = IriFormat::new(IriGrammar::Uri).is_valid(text);
            let _ = IriFormat::STANDARD.is_valid(text);
            let _ = UriTemplateFormat::STANDARD.is_valid(text);
            let _ = HostPortFormat::STANDARD.is_valid(text);
            let _ = HostFormat::STANDARD.is_valid(text);
        }
    });
    assert_eq!(count, (0, 0, 0));
    // A refusal holds nothing of the text, and a read that refuses makes nothing.
    let long = "a".repeat(64);
    let (_, count) = counted(|| {
        for text in [
            "x..y",
            "b\u{fc}cher..example",
            "\u{b7}",
            "a b",
            "xn--a",
            "-a",
            long.as_str(),
        ] {
            assert!(HostNameFormat::STANDARD.read(text).is_err(), "{text}");
        }
        for text in ["a@@b", "@a", "a@", "a..b@c", "a@-b"] {
            assert!(MailboxFormat::STANDARD.read(text).is_err(), "{text}");
        }
        for text in ["http://[::1", "a b", "%zz", "http://h:p"] {
            assert!(
                IriFormat::new(IriGrammar::Uri).read(text).is_err(),
                "{text}"
            );
        }
        assert!(IriFormat::new(IriGrammar::Uri).read("\u{e9}").is_err());
        for text in ["{a", "{=a}", "{a:0}", "a b", "{a,}"] {
            assert!(UriTemplateFormat::STANDARD.read(text).is_err(), "{text}");
        }
        for text in ["", "[::1", "a:b:c", "a:70000"] {
            assert!(HostPortFormat::STANDARD.read(text).is_err(), "{text}");
        }
        assert!(decode_punycode("\u{e9}").is_err());
        assert!(Ipv4AddressFormat::STANDARD.read("1.2.3").is_err());
        assert!(EuiFormat::STANDARD.read_u64("00").is_err());
        assert!(EuiFormat::STANDARD.read("00").is_err());
    });
    assert_eq!(count, (0, 0, 0));
}

/// A text that is written is made once and kept at its size: the string of an expansion is grown as
/// it is written, in the doublings of a `String`, and shrunk to the text that it holds; Punycode
/// is made in the room it needs.
#[test]
fn a_text_that_is_written_is_kept_at_its_size() {
    let template = UriTemplateFormat::STANDARD
        .read("{/list*,path:4}{?x,y}")
        .unwrap();
    let variables = |name: &str| match name {
        "list" => Some(Value::List(vec!["red".into(), "green".into()])),
        "path" => Some(Value::String("/foo/bar".into())),
        "x" => Some(Value::String("1024".into())),
        _ => None,
    };
    // What the caller's own function allocates is the caller's, and is taken away.
    let (_, given) = counted(|| {
        for name in ["list", "path", "x", "y"] {
            let _ = variables(name);
        }
    });
    let (text, count) = counted(|| template.expand(variables));
    let text = text.unwrap();
    assert_eq!(text, "/red/green/%2Ffoo?x=1024");
    assert_eq!(text.capacity(), text.len());
    // The growth of a `String` is by doubling from 8, so a text of 24 octets is made in 8, 16
    // and 32 and shrunk to 24, and nothing more.
    let count = (count.0 - given.0, count.1 - given.1, count.2 - given.2);
    assert_eq!(count, (1, 3, 8 + 16 + 32 + 24));
    // Nothing to write is nothing allocated.
    let (text, count) = counted(|| {
        UriTemplateFormat::STANDARD
            .read("x")
            .unwrap()
            .expand(|_| None)
    });
    assert_eq!(text.unwrap(), "x");
    let _ = count;
    let (_, count) = counted(|| template.expand(|_| None).unwrap());
    assert_eq!(count, (0, 0, 0));
    // A write of an address, a network and an EUI reserves what it appends, once, and a sink of
    // room enough takes it with no allocation; their octets are made at their size.
    let (text, count) = counted(|| {
        let mut text = String::new();
        EuiFormat::STANDARD
            .write_parts(&mut text, 0x5E00_5300)
            .unwrap();
        text
    });
    assert_eq!(text, "00-00-5E-00-53-00");
    assert_eq!(count, (1, 0, 17));
    let mut room = String::with_capacity(128);
    let (_, count) = counted(|| {
        EuiFormat::STANDARD.write_parts(&mut room, 0).unwrap();
        Ipv4AddressFormat::STANDARD
            .write(&mut room, std::net::Ipv4Addr::BROADCAST)
            .unwrap();
        Ipv6NetworkFormat::STANDARD
            .write_parts(&mut room, u128::MAX, 128)
            .unwrap();
        assert!(
            EuiFormat::STANDARD
                .write_parts(&mut room, u64::MAX)
                .is_err()
        );
    });
    assert_eq!(count, (0, 0, 0));
    assert_eq!(
        room,
        "00-00-00-00-00-00255.255.255.255ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
    );
    let (octets, count) = counted(|| EuiFormat::STANDARD.read("00-00-5E-00-53-00"));
    assert_eq!(octets.unwrap(), [0, 0, 0x5E, 0, 0x53, 0]);
    assert_eq!(count, (1, 0, 6));
    let (text, count) = counted(|| encode_punycode("\u{644}\u{64a}\u{647}"));
    let text = text.unwrap();
    assert_eq!(text.capacity(), text.len());
    assert_eq!(count.0, 1);
    let (text, count) = counted(|| decode_punycode("egbpdaj6bu4bxfgehfvwxn"));
    assert_eq!(text.unwrap().capacity(), 34);
    assert_eq!(count, (1, 0, 34));
}

/// A read of the caller's text, a value function and a question of whether a value is written
/// allocate nothing, of a name, a host, a host and port, a mailbox, a reference and a template; a
/// write allocates only where its sink grows.
#[test]
fn a_read_of_the_text_or_the_parts_allocates_nothing() {
    let name = HostNameFormat::STANDARD
        .read("B\u{fc}cher.example")
        .unwrap();
    let host_port = HostPortFormat::STANDARD.read("example.com:80").unwrap();
    let mailbox = MailboxFormat::STANDARD.read("a@example.com").unwrap();
    let iri = IriFormat::STANDARD.read("http://a/b?c#d").unwrap();
    let template = UriTemplateFormat::STANDARD.read("{a}{b}").unwrap();
    let mut sink = String::with_capacity(256);
    let (_, count) = counted(|| {
        assert!(HostNameFormat::STANDARD.read_str("example.com").is_ok());
        assert!(
            HostNameFormat::STANDARD
                .read_str("xn--bcher-kva.example")
                .is_ok()
        );
        let _ = HostNameFormat::STANDARD.read_value("example.com", |_, idn| idn);
        let _ = HostFormat::STANDARD.read_value("[::1]", |parts| parts);
        let _ = HostPortFormat::STANDARD.read_value("a.example:80", |_, port| port);
        let _ = MailboxFormat::STANDARD.read_value("a@example.com", |_, at| at);
        let _ = IriFormat::STANDARD.read_value("http://a/b?c#d", |_, parts| parts);
        let _ = UriTemplateFormat::STANDARD.read_value("x{a}", |_, level| level);
        assert!(HostNameFormat::STANDARD.is_writable(&name));
        assert!(HostPortFormat::STANDARD.is_writable(&host_port));
        assert!(MailboxFormat::STANDARD.is_writable(&mailbox));
        assert!(IriFormat::STANDARD.is_writable(&iri));
        HostNameFormat::STANDARD.write(&mut sink, &name).unwrap();
        HostPortFormat::STANDARD
            .write(&mut sink, &host_port)
            .unwrap();
        HostFormat::STANDARD
            .write_parts(&mut sink, HostParts::Ipv6(1))
            .unwrap();
        MailboxFormat::STANDARD.write(&mut sink, &mailbox).unwrap();
        IriFormat::STANDARD.write(&mut sink, &iri).unwrap();
    });
    assert_eq!(count, (0, 0, 0));
    // A template's names are ordered once, to find the first use of each, and so its write judges
    // them as its read does.
    let (_, count) = counted(|| UriTemplateFormat::STANDARD.write(&mut sink, &template));
    assert_eq!(count.1, 0);
    assert!(sink.ends_with("{a}{b}"));
}

/// A generator of numbers, which is the same in every run.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Texts of the pieces that addresses, networks and EUIs are made of, and of characters beyond
/// them: one of ASCII, two octets, three, four, and an octet of no character.
fn generated(random: &mut Random) -> Vec<u8> {
    const PIECES: [&[u8]; 24] = [
        b"0",
        b"1",
        b"9",
        b"a",
        b"F",
        b"00",
        b"ff",
        b"255",
        b"256",
        b"10",
        b".",
        b".",
        b":",
        b"::",
        b"-",
        b"/",
        b"/8",
        b"/24",
        b"/64",
        b"/129",
        "\u{e9}".as_bytes(),
        "\u{3000}".as_bytes(),
        "\u{10000}".as_bytes(),
        b"\xff",
    ];
    let mut text = Vec::new();
    for _ in 0..random.below(24) {
        text.extend_from_slice(PIECES[random.below(PIECES.len())]);
    }
    text
}

/// The text of an address, a network or an EUI, of 10.0.0.0/8 and 2001:db8::/32 often, and a
/// piece put in it at times.
fn spelled(random: &mut Random) -> Vec<u8> {
    let mut wide = || {
        let mut bits = 0u128;
        for _ in 0..8 {
            bits = (bits << 16) | random.below(1 << 16) as u128;
        }
        bits
    };
    let bits = wide();
    let mut text = match random.below(6) {
        0 => std::net::Ipv4Addr::from(bits as u32).to_string(),
        1 => std::net::Ipv4Addr::from(0x0A00_0000 | (bits as u32 & 0xFF_FFFF)).to_string(),
        2 => std::net::Ipv6Addr::from(bits).to_string(),
        3 => std::net::Ipv6Addr::from((0x2001_0DB8 << 96) | (bits & (u128::MAX >> 32))).to_string(),
        4 => std::net::Ipv6Addr::from(bits & !(u128::MAX >> 64)).to_string(),
        _ => (0..6)
            .map(|at| format!("{:02X}", (bits >> (8 * at)) as u8))
            .collect::<Vec<_>>()
            .join("-"),
    };
    if random.below(2) == 0 {
        let length = random.below(130);
        text = format!("{text}/{length}");
    }
    let mut text = text.into_bytes();
    if random.below(4) == 0 {
        let piece = generated(random);
        let at = random.below(text.len() + 1);
        text.splice(at..at, piece.into_iter().take(2));
    }
    text
}

/// Each check answers as its read or its write does, over generated texts and the values read of
/// them, and allocates nothing, whether the answer is yes or no.
#[test]
fn a_check_answers_as_the_read_and_allocates_nothing() {
    let within = Ipv4AddressFormat::builder()
        .within(&[Ipv4Network::parse("10.0.0.0/8").unwrap()])
        .excluding(&[Ipv4Network::parse("10.9.0.0/16").unwrap()])
        .build()
        .unwrap();
    let six = Ipv6AddressFormat::builder()
        .excluding(&[Ipv6Network::parse("2001:db8::/32").unwrap()])
        .build()
        .unwrap();
    let net4 = Ipv4NetworkFormat::builder()
        .min_prefix(8)
        .max_prefix(24)
        .within(&[Ipv4Network::parse("10.0.0.0/8").unwrap()])
        .build()
        .unwrap();
    let net6 = Ipv6NetworkFormat::builder()
        .max_prefix(64)
        .excluding(&[Ipv6Network::parse("2001:db8::/32").unwrap()])
        .build()
        .unwrap();
    let mut random = Random(0x2545_F491_4F6C_DD1D);
    let mut answered = [0usize; 2];
    for round in 0..100_000 {
        let text = if round % 2 == 0 {
            generated(&mut random)
        } else {
            spelled(&mut random)
        };
        let text = text.as_slice();
        macro_rules! checked {
            ($wide:expr, $($format:expr),+) => {$(
                let read = $format.read(text);
                let (valid, count) = counted(|| $format.is_valid(text));
                assert_eq!((valid, count), (read.is_ok(), (0, 0, 0)), "{text:?}");
                let (_, count) = counted(|| $format.try_read(text));
                assert_eq!(count, (0, 0, 0), "{text:?}");
                let (_, count) = counted(|| $format.try_read_str(text));
                assert_eq!(count, (0, 0, 0), "{text:?}");
                if let Ok(given) = core::str::from_utf8(text) {
                    let (writable, count) = counted(|| $format.is_writable_str(given));
                    assert_eq!((writable, count), (read.is_ok(), (0, 0, 0)), "{text:?}");
                }
                if let Ok(value) = $wide.read(text) {
                    let (writable, count) = counted(|| $format.is_writable(value));
                    assert_eq!((writable, count), (read.is_ok(), (0, 0, 0)), "{text:?}");
                }
                answered[usize::from(read.is_ok())] += 1;
            )+};
        }
        checked!(
            Ipv4AddressFormat::STANDARD,
            Ipv4AddressFormat::STANDARD,
            within
        );
        checked!(
            Ipv6AddressFormat::STANDARD,
            Ipv6AddressFormat::STANDARD,
            six
        );
        checked!(
            Ipv4NetworkFormat::STANDARD,
            Ipv4NetworkFormat::STANDARD,
            net4
        );
        checked!(
            Ipv6NetworkFormat::STANDARD,
            Ipv6NetworkFormat::STANDARD,
            net6
        );
        let (valid, count) = counted(|| EuiFormat::STANDARD.is_valid(text));
        assert_eq!(
            (valid, count),
            (EuiFormat::STANDARD.read_u64(text).is_ok(), (0, 0, 0))
        );
    }
    // The texts read and refused, which a change to the generator has to keep.
    assert_eq!(answered, [772_118, 27_882]);
}

/// Texts of the pieces that names, hosts and ports, mailboxes, references and templates are made
/// of, of a combining mark among them, and of an octet of no character.
fn named(random: &mut Random) -> Vec<u8> {
    const PIECES: [&[u8]; 36] = [
        b"a",
        b"B",
        b"z9",
        b"-",
        b".",
        b".",
        b"xn--bcher-kva",
        b"xn--",
        b"1",
        b"255",
        b":",
        b":",
        b"80",
        b"[",
        b"]",
        b"::1",
        b"@",
        b"\"",
        b"%41",
        b"%",
        b"/",
        b"//",
        b"?",
        b"#",
        b"{",
        b"}",
        b"+",
        b",",
        b"*",
        b"http:",
        b" ",
        b"\xff",
        "b\u{fc}cher".as_bytes(),
        "\u{5d0}".as_bytes(),
        "\u{301}".as_bytes(),
        "\u{1f600}".as_bytes(),
    ];
    let mut text = Vec::new();
    if random.below(2) == 0 {
        text.extend_from_slice(
            [b"http://".as_slice(), b"a@", b"[::1]:", b"example."][random.below(4)],
        );
    }
    for _ in 0..random.below(16) {
        text.extend_from_slice(PIECES[random.below(PIECES.len())]);
    }
    text
}

/// Each check of a name, a host, a host and port, a mailbox, a reference and a template answers as
/// its read or its write does, over generated texts and the values read of them, and allocates
/// nothing. A text of a label that NFC's quick check leaves open is not asked: what such a label
/// takes of the heap is not promised, as
/// `a_run_of_combining_marks_is_the_one_allocation_of_a_check` says.
#[test]
fn a_check_of_a_name_or_a_reference_answers_as_the_read_and_allocates_nothing() {
    let ascii = HostNameFormat::builder().refuse_idn(true).build().unwrap();
    let ports = HostPortFormat::builder()
        .refuse_no_port(true)
        .min_port(10)
        .max_port(100)
        .build()
        .unwrap();
    let mail = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .allow_internationalized(true)
        .max_length(12)
        .build()
        .unwrap();
    let uri = IriFormat::new(IriGrammar::Uri);
    let http = IriFormat::builder()
        .schemes(&["http"])
        .refuse_relative(true)
        .refuse_fragment(true)
        .max_length(20)
        .build()
        .unwrap();
    let level = UriTemplateFormat::builder()
        .max_level(2)
        .max_length(12)
        .build()
        .unwrap();
    let wide_mail = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .allow_internationalized(true)
        .build()
        .unwrap();
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut answered = [0usize; 2];
    for _ in 0..100_000 {
        let text = named(&mut random);
        if !settled(&text) {
            continue;
        }
        let text = text.as_slice();
        macro_rules! checked {
            ($wide:expr, $($format:expr),+) => {$(
                let read = $format.read(text);
                let (valid, count) = counted(|| $format.is_valid(text));
                assert_eq!((valid, count), (read.is_ok(), (0, 0, 0)), "{text:?}");
                let (_, count) = counted(|| $format.try_read_str(text));
                assert_eq!(count, (0, 0, 0), "{text:?}");
                if read.is_err() {
                    let (_, count) = counted(|| $format.try_read(text));
                    assert_eq!(count, (0, 0, 0), "{text:?}");
                }
                if let Ok(given) = core::str::from_utf8(text) {
                    let (writable, count) = counted(|| $format.is_writable_str(given));
                    assert_eq!((writable, count), (read.is_ok(), (0, 0, 0)), "{text:?}");
                }
                if let Ok(value) = $wide.read(text) {
                    let (writable, count) = counted(|| $format.is_writable(&value));
                    assert_eq!((writable, count.0 + count.1), (read.is_ok(), 0), "{text:?}");
                }
                answered[usize::from(read.is_ok())] += 1;
            )+};
        }
        checked!(HostNameFormat::STANDARD, HostNameFormat::STANDARD, ascii);
        checked!(HostFormat::STANDARD, HostFormat::STANDARD);
        checked!(HostPortFormat::STANDARD, HostPortFormat::STANDARD, ports);
        checked!(wide_mail, MailboxFormat::STANDARD, mail);
        checked!(IriFormat::STANDARD, IriFormat::STANDARD, uri, http);
        checked!(
            UriTemplateFormat::STANDARD,
            UriTemplateFormat::STANDARD,
            level
        );
    }
    // The texts read and refused, which a change to the generator has to keep.
    assert_eq!(answered, [894_250, 92_654]);
}

/// Whether NFC's quick check settles each label of a text, as Yes or as No, asked of the quick
/// check of `unicode-normalization`, which ltr8-unicode-identifier brings. A label is a run of the
/// text between octets of ASCII that are no letter, digit or hyphen, or of no character; an A-label
/// is asked of what its Punycode decodes to.
fn settled(text: &[u8]) -> bool {
    text.split(|&octet| octet < 0x80 && !octet.is_ascii_alphanumeric() && octet != b'-')
        .all(|label| {
            let label = String::from_utf8_lossy(label);
            let decoded = match label.get(..4) {
                Some(prefix) if prefix.eq_ignore_ascii_case("xn--") => {
                    decode_punycode(&label[4..]).unwrap_or_default()
                }
                _ => label.into_owned(),
            };
            is_nfc_quick(decoded.chars()) != IsNormalized::Maybe
        })
}

/// A name of labels weighted to what NFC's check holds on its stack: combining marks that the
/// quick check settles and that it leaves open, characters that decompose to two, three and four,
/// Hangul jamo and syllables, and letters; and an A-label of such a label at times.
fn marked(random: &mut Random) -> String {
    const PIECES: [&str; 30] = [
        "a", "q", "x", "-", "1", "\u{301}", "\u{300}", "\u{316}", "\u{327}", "\u{345}", "\u{308}",
        "\u{5b0}", "\u{94d}", "\u{340}", "\u{e9}", "\u{1e17}", "\u{1f82}", "\u{1f80}", "\u{1d5}",
        "\u{390}", "\u{fb2c}", "\u{1100}", "\u{1161}", "\u{11a8}", "\u{ac00}", "\u{ac01}",
        "\u{5d0}", "\u{915}", "\u{df}", "\u{3007}",
    ];
    let labels = 1 + random.below(3);
    let mut name = String::new();
    for at in 0..labels {
        if at > 0 {
            name.push('.');
        }
        let mut label: String = (0..1 + random.below(7))
            .map(|_| PIECES[random.below(PIECES.len())])
            .collect();
        if random.below(5) == 0 && !label.is_ascii() {
            if let Ok(punycode) = encode_punycode(&label) {
                label = format!("xn--{punycode}");
            }
        }
        name.push_str(&label);
    }
    name
}

/// The guarantee: a check, a quiet read and a refusal of a name each of whose labels NFC's quick
/// check settles take nothing from the heap, in every call that judges a text as a host name, over
/// 300,000 generated names, of which more than 100,000 are settled. A label that the quick check
/// leaves open may take the heap, since the NFC check of the released ltr8-unicode-identifier keeps
/// four characters on its stack; the examples that do, each beside one that does not, are those of
/// `HostNameFormat`'s doc. The exact condition is that crate's and is not promised, so the examples
/// are asked and not a rule of them.
#[test]
fn a_run_of_combining_marks_is_the_one_allocation_of_a_check() {
    let mail = MailboxFormat::builder()
        .allow_internationalized(true)
        .build()
        .unwrap();
    let ascii = HostNameFormat::builder().refuse_idn(true).build().unwrap();
    let calls = |name: &str, idn: bool| -> Vec<(&'static str, usize)> {
        let with_port = format!("{name}:80");
        let mailbox = format!("a@{name}");
        let parts = HostParts::Name { text: name, idn };
        let mut sink = String::with_capacity(2 * name.len() + 16);
        let mut asked = vec![
            (
                "a host name's is_valid",
                counted(|| HostNameFormat::STANDARD.is_valid(name)).1,
            ),
            (
                "a host name's try_read_str",
                counted(|| HostNameFormat::STANDARD.try_read_str(name).is_some()).1,
            ),
            (
                "a host name's is_writable_str",
                counted(|| HostNameFormat::STANDARD.is_writable_str(name)).1,
            ),
            (
                "an ASCII host name's is_valid",
                counted(|| ascii.is_valid(name)).1,
            ),
            (
                "a host's is_valid",
                counted(|| HostFormat::STANDARD.is_valid(name)).1,
            ),
            (
                "a host's is_writable_parts",
                counted(|| HostFormat::STANDARD.is_writable_parts(parts)).1,
            ),
            (
                "a host and port's is_valid",
                counted(|| HostPortFormat::STANDARD.is_valid(with_port.as_str())).1,
            ),
            (
                "a host and port's is_writable_parts",
                counted(|| HostPortFormat::STANDARD.is_writable_parts(parts, Some(80))).1,
            ),
            (
                "a host and port's write_parts",
                counted(|| {
                    HostPortFormat::STANDARD
                        .write_parts(&mut sink, parts, Some(80))
                        .is_ok()
                })
                .1,
            ),
            (
                "a mailbox's is_valid",
                counted(|| mail.is_valid(mailbox.as_str())).1,
            ),
        ];
        if !HostNameFormat::STANDARD.is_valid(name) {
            asked.push((
                "a host name's refused read",
                counted(|| HostNameFormat::STANDARD.read(name).is_err()).1,
            ));
            asked.push((
                "a host name's refused try_read",
                counted(|| HostNameFormat::STANDARD.try_read(name).is_none()).1,
            ));
            sink.clear();
            asked.push((
                "a host name's refused write_str",
                counted(|| HostNameFormat::STANDARD.write_str(&mut sink, name).is_err()).1,
            ));
        }
        asked
            .into_iter()
            .map(|(call, count)| (call, count.0 + count.1))
            .collect()
    };
    let mut random = Random(0xD1B5_4A32_D192_ED03);
    let mut asked = [0usize; 2];
    for _ in 0..300_000 {
        let name = marked(&mut random);
        if !settled(name.as_bytes()) {
            asked[1] += 1;
            continue;
        }
        asked[0] += 1;
        for (call, count) in calls(&name, !name.is_ascii() || name.contains("xn--")) {
            assert_eq!(count, 0, "{name:?}, {call}");
        }
    }
    // The names settled and left open, which a change to the generator has to keep.
    assert_eq!(asked, [117_140, 182_860]);
    // Each example that takes the heap, beside one that does not.
    for (example, label, allocates) in [
        (
            "U+1F82, U+1F82 and U+1161",
            "\u{1f82}\u{1f82}\u{1161}",
            true,
        ),
        ("U+1F82 and U+1161", "\u{1f82}\u{1161}", false),
        ("q, U+0301 and U+1F82", "q\u{301}\u{1f82}", true),
        ("q, U+0301 and U+1F80", "q\u{301}\u{1f80}", false),
        (
            "U+00E9, three U+0301 and a",
            "\u{e9}\u{301}\u{301}\u{301}a",
            true,
        ),
        ("U+00E9, two U+0301 and a", "\u{e9}\u{301}\u{301}a", false),
        (
            "x, four U+0301 and y",
            "x\u{301}\u{301}\u{301}\u{301}y",
            true,
        ),
        ("x, three U+0301 and y", "x\u{301}\u{301}\u{301}y", false),
        ("U+1E17, two U+0301 and y", "\u{1e17}\u{301}\u{301}y", true),
        ("U+1E17, one U+0301 and y", "\u{1e17}\u{301}y", false),
    ] {
        assert!(!settled(label.as_bytes()), "{example}");
        let name = format!("{label}.example");
        let (_, count) = counted(|| HostNameFormat::STANDARD.is_valid(name.as_str()));
        assert_eq!(count.0 + count.1 > 0, allocates, "{example}");
    }
}
