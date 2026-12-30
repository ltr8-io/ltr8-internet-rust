//! What a refusal says. It names a reason and a place, and shows no character of the text.

use std::collections::BTreeSet;
use std::error::Error;

use ltr8_internet::{
    AddressConstraint, AddressReason, EuiFormat, EuiReason, EuiWidth, ExpansionReason,
    HostNameFormat, HostNameReason, HostPortConstraint, HostPortFormat, HostReason,
    Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat, Ipv6NetworkFormat,
    IriConstraint, IriFormat, IriGrammar, IriReason, MailboxConstraint, MailboxFormat,
    MailboxReason, NetworkConstraint, NetworkReason, PunycodeReason, UnwritableReason,
    UriTemplateConstraint, UriTemplateFormat, UriTemplateReason, decode_punycode,
};

/// A marker that no message of the library holds, and that every text below does.
const MARKER: &str = "QXZJq";

fn shows_nothing(error: &(dyn Error + 'static), what: &str) {
    for shown in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert!(
            !shown.contains("QXZJ") && !shown.contains('\u{1F600}') && !shown.contains('\u{e9}'),
            "{what}: {shown}"
        );
        assert!(error.source().is_none(), "{what} has a cause");
    }
}

/// Every refusal of every read, for a text that holds a marker and characters of a script, shows
/// no character of the text, in `Display` or in `Debug`, nor in the alternate form of either.
#[test]
fn a_refusal_shows_nothing_of_the_text() {
    let m = MARKER;
    let emoji = "\u{1F600}";
    let texts = [
        m.to_string(),
        format!("{m}.example"),
        format!("a.{m}\u{e9}.example"),
        format!("{m}@example.com"),
        format!("a@{m}.com"),
        format!("a@{m}\u{e9}"),
        format!("http://{m}:x/{emoji}"),
        format!("http://[{m}]/"),
        format!("//{m}%zz"),
        format!("{{{m}"),
        format!("{{{m}:0}}"),
        format!("{{={m}}}"),
        format!("{m}:{m}:{m}"),
        format!("[{m}]:80"),
        format!("{m}:99999"),
        format!("1.2.{m}"),
        format!("{m}/8"),
        format!("00-00-{m}"),
        format!("{emoji}{m}"),
        format!("xn--{m}"),
        format!("{m}\u{e9}"),
        format!(
            "{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}{m}"
        ),
    ];
    let mut shown = 0;
    for text in &texts {
        let text = text.as_str();
        macro_rules! check {
            ($read:expr, $what:literal) => {
                if let Err(error) = $read {
                    shows_nothing(&error, $what);
                    shown += 1;
                }
            };
        }
        check!(HostNameFormat::STANDARD.read(text), "host name");
        check!(ltr8_internet::HostFormat::STANDARD.read(text), "host");
        check!(HostPortFormat::STANDARD.read(text), "host and port");
        check!(MailboxFormat::STANDARD.read(text), "mailbox");
        check!(IriFormat::new(IriGrammar::Uri).read(text), "URI");
        check!(IriFormat::STANDARD.read(text), "IRI");
        check!(UriTemplateFormat::STANDARD.read(text), "template");
        check!(Ipv4AddressFormat::STANDARD.read(text), "IPv4");
        check!(Ipv6AddressFormat::STANDARD.read(text), "IPv6");
        check!(Ipv4Network::parse(text), "network");
        check!(ltr8_internet::Ipv6Network::parse(text), "network");
        check!(
            Ipv4NetworkFormat::STANDARD.read(text),
            "network with no host bit"
        );
        check!(
            Ipv6NetworkFormat::STANDARD.read(text),
            "network with no host bit"
        );
        check!(EuiFormat::STANDARD.read_u64(text), "EUI");
        check!(EuiFormat::new(EuiWidth::Eui64).read_u64(text), "EUI-64");
        check!(decode_punycode(text), "Punycode");
        check!(
            ltr8_internet::MailboxFormat::builder()
                .allow_dot_atom_domain(true)
                .max_length(10)
                .build()
                .unwrap()
                .read(text),
            "mailbox of a length"
        );
        check!(
            ltr8_internet::IriFormat::builder()
                .grammar(IriGrammar::Uri)
                .schemes(&["z"])
                .build()
                .unwrap()
                .read(text),
            "URI of a scheme"
        );
    }
    // Most of these refuse most of the reads, and each read refused some.
    assert!(shown > 100, "{shown}");
}

/// A text of octets that are no UTF-8 is refused with a reason and an index, and nothing of the
/// octets: no `U+` name, no escape, no replacement character and no cause.
#[test]
fn a_refusal_of_ill_formed_octets_shows_nothing_of_them() {
    let texts: [&[u8]; 6] = [
        b"a.\xE2\x82.example",
        b"\xF0\x9F\x98",
        b"a@\xE2\x82",
        b"s:/\xE2\x82\xF0\x9F\x98 x",
        b"{\xE2\x82}",
        b"xn--\xF0\x9F\x98",
    ];
    let mut shown = 0;
    for text in texts {
        macro_rules! check {
            ($read:expr) => {
                if let Err(error) = $read {
                    for shown_form in [
                        error.to_string(),
                        format!("{error:?}"),
                        format!("{error:#?}"),
                    ] {
                        assert!(
                            !shown_form.contains("U+")
                                && !shown_form.contains("\\x")
                                && !shown_form.contains('\u{FFFD}')
                                && !shown_form.contains("0xE2")
                                && !shown_form.contains("0xe2"),
                            "{shown_form}"
                        );
                    }
                    assert!(Error::source(&error).is_none());
                    shown += 1;
                }
            };
        }
        check!(HostNameFormat::STANDARD.read(text));
        check!(HostPortFormat::STANDARD.read(text));
        check!(MailboxFormat::STANDARD.read(text));
        check!(IriFormat::new(IriGrammar::Uri).read(text));
        check!(IriFormat::STANDARD.read(text));
        check!(UriTemplateFormat::STANDARD.read(text));
        check!(decode_punycode(text));
        check!(Ipv4AddressFormat::STANDARD.read(text));
        check!(Ipv6NetworkFormat::STANDARD.read(text));
        check!(EuiFormat::STANDARD.read_u64(text));
    }
    assert!(shown > 45, "{shown}");
}

/// A refusal says its reason and its place in bytes, and the option that it names, in the words
/// that this test holds, so that a message does not change unseen.
#[test]
fn a_refusal_says_its_reason_and_its_place() {
    let error = Ipv4AddressFormat::STANDARD.read("1.2.3.256").unwrap_err();
    assert_eq!(error.to_string(), "a decimal octet above 255, at byte 8");
    assert_eq!(
        format!("{error:?}"),
        "Syntax { reason: OctetAbove255, index: 8 }"
    );
    let error = Ipv4NetworkFormat::STANDARD.read("10.0.0.1/8").unwrap_err();
    assert_eq!(error.to_string(), "the network has a host bit set");
    assert_eq!(format!("{error:?}"), "HostBits");
    let error = Ipv4NetworkFormat::builder()
        .min_prefix(16)
        .build()
        .unwrap()
        .read("10.0.0.0/8")
        .unwrap_err();
    assert_eq!(error.to_string(), "the min_prefix option refuses it");
    assert_eq!(
        format!("{error:?}"),
        "Bound { constraint: MinPrefix, bound: 16 }"
    );
    let error = Ipv4NetworkFormat::STANDARD
        .write_parts(&mut String::new(), 0, 33)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "a prefix length above the width of the address"
    );
    assert_eq!(format!("{error:?}"), "Unwritable { reason: PrefixLength }");
    let error = EuiFormat::STANDARD
        .write_parts(&mut String::new(), 1 << 48)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "an EUI of another width than the format's"
    );
    assert_eq!(format!("{error:?}"), "Unwritable { reason: EuiWidth }");
    let error = Ipv4AddressFormat::builder()
        .within(&["10.0.0.0/8".parse().unwrap()])
        .build()
        .unwrap()
        .write(&mut String::new(), std::net::Ipv4Addr::LOCALHOST)
        .unwrap_err();
    assert_eq!(error.to_string(), "the within option refuses it");
    let error = HostNameFormat::STANDARD.read("a..b").unwrap_err();
    assert_eq!(error.to_string(), "an empty label, at byte 2");
    let error = HostNameFormat::STANDARD.read(&"a".repeat(254)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "a label of more than 63 octets as an A-label, at byte 0"
    );
    let error = HostNameFormat::STANDARD
        .read(
            &[
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(62),
            ]
            .join("."),
        )
        .unwrap_err();
    // 63 + 1 + 63 + 1 + 63 + 1 + 62 = 254 octets as A-labels.
    assert_eq!(
        error.to_string(),
        "a name of more than 253 octets as A-labels"
    );
    let error = HostNameFormat::STANDARD.read("\u{e9}.example");
    assert!(error.is_ok());
    let error = ltr8_internet::HostNameFormat::builder()
        .refuse_idn(true)
        .build()
        .unwrap()
        .read("a.\u{e9}.example")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "an internationalized label, which the refuse_idn option refuses, at byte 2"
    );
    let name = HostNameFormat::STANDARD.read("a.\u{e9}.example").unwrap();
    let error = ltr8_internet::HostNameFormat::builder()
        .refuse_idn(true)
        .build()
        .unwrap()
        .write(&mut String::new(), &name)
        .unwrap_err();
    // The index is into the text the write would have appended, `a.é.example`.
    assert_eq!(
        error.to_string(),
        "an internationalized label, which the refuse_idn option refuses, at byte 2"
    );
    assert_eq!(
        format!("{error:?}"),
        "Syntax { reason: InternationalizedLabel, index: Some(2) }"
    );
    let error = HostPortFormat::builder()
        .refuse_idn(true)
        .build()
        .unwrap()
        .read("a.xn--bcher-kva:80")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "the host is refused: an internationalized label, which the refuse_idn option refuses, \
         at byte 2"
    );
    let error = IriFormat::builder()
        .refuse_relative(true)
        .build()
        .unwrap()
        .read("//a/b")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "no scheme, which the refuse_relative option refuses, at byte 0"
    );
    let error = IriFormat::builder()
        .refuse_fragment(true)
        .build()
        .unwrap()
        .read("s:a#b")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "a fragment, which the refuse_fragment option refuses, at byte 3"
    );
    let error = IriFormat::new(IriGrammar::Uri)
        .read("http://h:80x")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "a port that holds a character that is no digit, at byte 11"
    );
    let error = MailboxFormat::STANDARD.read("a@").unwrap_err();
    assert_eq!(error.to_string(), "an empty domain, at byte 2");
    let error = UriTemplateFormat::STANDARD.read("{a").unwrap_err();
    assert_eq!(
        error.to_string(),
        "an expression that is not closed, at byte 0"
    );
    let error = HostPortFormat::STANDARD.read("a:70000").unwrap_err();
    assert_eq!(error.to_string(), "a port above 65535, at byte 2");
    // A bound on a port or a level says its option, and its figure is data alone.
    let error = HostPortFormat::builder()
        .min_port(1000)
        .build()
        .unwrap()
        .read("a:80")
        .unwrap_err();
    assert_eq!(error.to_string(), "the min_port option refuses it");
    assert_eq!(
        format!("{error:?}"),
        "Bound { constraint: MinPort, bound: 1000 }"
    );
    let error = HostPortFormat::builder()
        .refuse_no_port(true)
        .build()
        .unwrap()
        .read("a")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "no port, which the refuse_no_port option refuses, at byte 1"
    );
    let error = UriTemplateFormat::builder()
        .max_level(1)
        .build()
        .unwrap()
        .read("{+a}")
        .unwrap_err();
    assert_eq!(error.to_string(), "the max_level option refuses it");
    assert_eq!(
        format!("{error:?}"),
        "Bound { constraint: MaxLevel, bound: 1 }"
    );
    let error = IriFormat::builder()
        .schemes(&["https"])
        .build()
        .unwrap()
        .read("ftp://a")
        .unwrap_err();
    assert_eq!(error.to_string(), "the schemes option refuses it");
    assert_eq!(
        format!("{error:?}"),
        "Constraint { constraint: Schemes, scheme_end: Some(3) }"
    );
    let error = decode_punycode("a-\u{e9}").unwrap_err();
    assert_eq!(
        error.to_string(),
        "a character that is no base-36 digit, at byte 2"
    );
}

/// The reasons of each format are listed by `ALL`, each with a code of its own, upper case with
/// underscores, a message of its own, and no two alike.
#[test]
fn every_reason_and_every_option_has_a_name_of_its_own() {
    fn distinct<T: Copy + std::fmt::Display>(
        all: &[T],
        code: impl Fn(T) -> &'static str,
        upper: bool,
    ) {
        let mut codes = BTreeSet::new();
        let mut messages = BTreeSet::new();
        for &member in all {
            let code = code(member);
            assert!(!code.is_empty());
            if upper {
                assert!(
                    code.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
                    "{code}"
                );
            } else {
                assert!(
                    code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                    "{code}"
                );
            }
            assert!(codes.insert(code), "{code} twice");
            let message = member.to_string();
            assert!(!message.is_empty());
            assert!(!message.ends_with('.'), "{message}");
            assert!(messages.insert(message.clone()), "{message} twice");
        }
    }
    distinct(AddressReason::ALL, AddressReason::code, true);
    distinct(EuiReason::ALL, EuiReason::code, true);
    distinct(UnwritableReason::ALL, UnwritableReason::code, true);
    distinct(NetworkReason::ALL, NetworkReason::code, true);
    distinct(HostNameReason::ALL, HostNameReason::code, true);
    distinct(HostReason::ALL, HostReason::code, true);
    distinct(MailboxReason::ALL, MailboxReason::code, true);
    distinct(IriReason::ALL, IriReason::code, true);
    distinct(UriTemplateReason::ALL, UriTemplateReason::code, true);
    distinct(PunycodeReason::ALL, PunycodeReason::code, true);
    distinct(ExpansionReason::ALL, ExpansionReason::code, true);
    distinct(AddressConstraint::ALL, AddressConstraint::name, false);
    distinct(NetworkConstraint::ALL, NetworkConstraint::name, false);
    distinct(MailboxConstraint::ALL, MailboxConstraint::name, false);
    distinct(IriConstraint::ALL, IriConstraint::name, false);
    distinct(
        UriTemplateConstraint::ALL,
        UriTemplateConstraint::name,
        false,
    );
    let _ = HostPortConstraint::ALL;
}

#[test]
fn a_length_refusal_says_code_points_and_names_no_place() {
    let format = ltr8_internet::IriFormat::builder()
        .max_length(10)
        .build()
        .unwrap();
    assert_eq!(
        format
            .read("http://example.com/abc")
            .unwrap_err()
            .to_string(),
        "more code points than the max_length option admits"
    );
    let format = ltr8_internet::IriFormat::builder()
        .min_length(30)
        .build()
        .unwrap();
    assert_eq!(
        format.read("http://e.com/").unwrap_err().to_string(),
        "fewer code points than the min_length option admits"
    );
    let error = format.read("http://e.com/").unwrap_err();
    assert_eq!(
        format!("{error:?}"),
        "Length { constraint: MinLength, count: 13, bound: 30 }"
    );
    let error = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .max_length(3)
        .build()
        .unwrap()
        .read("a@bc")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "more code points than the max_length option admits"
    );
    let error = UriTemplateFormat::builder()
        .max_length(3)
        .build()
        .unwrap()
        .read("{ab}")
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "more code points than the max_length option admits"
    );
}
