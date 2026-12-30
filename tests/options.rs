//! Formats made of the same options, once resolved, are equal, and equal ones answer
//! every text alike. An option given at its default is held as one left out.

use std::collections::HashSet;

use ltr8_internet::{
    HostNameFormat, HostPortFormat, Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat,
    Ipv6AddressFormat, Ipv6Network, Ipv6NetworkFormat, IriFormat, IriGrammar, MailboxFormat,
    UriTemplateFormat,
};

fn v4(text: &str) -> Ipv4Network {
    Ipv4Network::parse(text).unwrap()
}

fn v6(text: &str) -> Ipv6Network {
    Ipv6Network::parse(text).unwrap()
}

fn hash_of<T: std::hash::Hash>(value: &T) -> u64 {
    use std::hash::{DefaultHasher, Hasher};
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Two formats that are equal hash alike, and answer every text of the list alike.
fn same<T: PartialEq + std::hash::Hash + std::fmt::Debug>(
    a: &T,
    b: &T,
    answers: impl Fn(&T, &str) -> String,
    texts: &[&str],
) {
    assert_eq!(a, b);
    assert_eq!(hash_of(a), hash_of(b));
    for text in texts {
        assert_eq!(answers(a, text), answers(b, text), "{text}");
    }
}

#[test]
fn address_formats_made_of_the_same_networks_are_equal_however_they_are_written() {
    let texts = [
        "10.0.0.0",
        "10.1.2.3",
        "9.255.255.255",
        "192.168.1.1",
        "172.16.0.1",
        "x",
    ];
    let answer = |format: &Ipv4AddressFormat, text: &str| format!("{:?}", format.read(text));
    let a = Ipv4AddressFormat::builder()
        .within(&[v4("10.0.0.0/8"), v4("192.168.0.0/16")])
        .build()
        .unwrap();
    // The other order, a repeat, a network the other holds, host bits that mean nothing, and a
    // list that is split into the networks that make it.
    let b = Ipv4AddressFormat::builder()
        .within(&[v4("192.168.0.0/16"), v4("10.0.0.0/8"), v4("10.0.0.0/8")])
        .build()
        .unwrap();
    let c = Ipv4AddressFormat::builder()
        .within(&[v4("10.1.2.3/8"), v4("10.1.0.0/16"), v4("192.168.5.5/16")])
        .build()
        .unwrap();
    same(&a, &b, answer, &texts);
    same(&a, &c, answer, &texts);
    // Two halves of a network are the network, and so are the halves of those: a set of addresses
    // is one list however it is cut.
    let halves = v4("10.0.0.0/8").halves().unwrap();
    let quarter = halves.1.halves().unwrap();
    let d = Ipv4AddressFormat::builder()
        .within(&[halves.0, quarter.0, quarter.1, v4("192.168.0.0/16")])
        .build()
        .unwrap();
    same(&a, &d, answer, &texts);
    // The halves of a network that has two a level up are not joined to a neighbour's.
    let apart = Ipv4AddressFormat::builder()
        .within(&[v4("10.0.0.0/9"), v4("10.128.0.0/9"), v4("192.168.0.0/16")])
        .build()
        .unwrap();
    same(&a, &apart, answer, &texts);
    let odd = Ipv4AddressFormat::builder()
        .within(&[v4("10.128.0.0/9"), v4("11.0.0.0/9")])
        .build()
        .unwrap();
    let whole = Ipv4AddressFormat::builder()
        .within(&[v4("10.128.0.0/8")])
        .build()
        .unwrap();
    assert_ne!(
        odd, whole,
        "10.128.0.0/9 and 11.0.0.0/9 are not the halves of one network"
    );
    assert!(odd.is_valid("11.1.0.0") && !whole.is_valid("11.1.0.0"));
    assert!(!odd.is_valid("10.1.0.0") && whole.is_valid("10.1.0.0"));
    // `excluding` empty is one left out; a list of one network twice is the one.
    let none = Ipv4AddressFormat::builder().excluding(&[]).build().unwrap();
    same(&none, &Ipv4AddressFormat::STANDARD, answer, &texts);
    let once = Ipv4AddressFormat::builder()
        .excluding(&[v4("10.0.0.0/8")])
        .build()
        .unwrap();
    let twice = Ipv4AddressFormat::builder()
        .excluding(&[v4("10.0.0.0/8"), v4("10.0.0.0/8")])
        .build()
        .unwrap();
    same(&once, &twice, answer, &texts);
    // Different options are different formats.
    assert_ne!(a, once);
    assert_ne!(
        Ipv4AddressFormat::builder()
            .within(&[v4("10.0.0.0/8")])
            .build()
            .unwrap(),
        Ipv4AddressFormat::builder()
            .excluding(&[v4("10.0.0.0/8")])
            .build()
            .unwrap()
    );
    // A setter that is called twice keeps the second.
    let second = Ipv4AddressFormat::builder()
        .within(&[v4("1.0.0.0/8")])
        .within(&[v4("10.0.0.0/8"), v4("192.168.0.0/16")])
        .build()
        .unwrap();
    same(&a, &second, answer, &texts);
    assert!(Ipv4AddressFormat::builder().within(&[]).build().is_err());
    // IPv6 as well.
    let answer6 = |format: &Ipv6AddressFormat, text: &str| format!("{:?}", format.read(text));
    let a6 = Ipv6AddressFormat::builder()
        .within(&[v6("2001:db8::/32"), v6("fe80::/10")])
        .build()
        .unwrap();
    let b6 = Ipv6AddressFormat::builder()
        .within(&[
            v6("fe80::1/10"),
            v6("2001:db8::1/32"),
            v6("2001:db8:1::/48"),
        ])
        .build()
        .unwrap();
    same(
        &a6,
        &b6,
        answer6,
        &["2001:db8::1", "fe80::1", "::1", "2001:db9::"],
    );
}

#[test]
fn network_formats_hold_a_default_as_an_option_left_out() {
    let texts = [
        "10.0.0.0/8",
        "10.0.0.0/0",
        "10.0.0.0/32",
        "10.0.0.1/8",
        "192.168.0.0/16",
        "x",
    ];
    let answer = |format: &Ipv4NetworkFormat, text: &str| format!("{:?}", format.read(text));
    let any = Ipv4NetworkFormat::builder().build().unwrap();
    assert_eq!(any, Ipv4NetworkFormat::STANDARD);
    // 0 is the least a prefix length is, and 32 the greatest.
    let defaults = Ipv4NetworkFormat::builder()
        .min_prefix(0)
        .max_prefix(32)
        .excluding(&[])
        .build()
        .unwrap();
    same(&any, &defaults, answer, &texts);
    let set = Ipv4NetworkFormat::builder().min_prefix(8).build().unwrap();
    assert_ne!(any, set);
    let a = Ipv4NetworkFormat::builder()
        .within(&[v4("10.0.0.0/8"), v4("10.1.0.0/16")])
        .max_prefix(24)
        .build()
        .unwrap();
    let b = Ipv4NetworkFormat::builder()
        .max_prefix(24)
        .within(&[v4("10.9.9.9/8")])
        .build()
        .unwrap();
    same(&a, &b, answer, &texts);
    let a6 = Ipv6NetworkFormat::builder()
        .max_prefix(128)
        .min_prefix(0)
        .build()
        .unwrap();
    assert_eq!(a6, Ipv6NetworkFormat::STANDARD);
    // A bound outside the width, and bounds that cross, make no format.
    assert!(Ipv4NetworkFormat::builder().min_prefix(33).build().is_err());
    assert!(Ipv4NetworkFormat::builder().max_prefix(33).build().is_err());
    assert!(
        Ipv6NetworkFormat::builder()
            .max_prefix(129)
            .build()
            .is_err()
    );
    assert!(
        Ipv4NetworkFormat::builder()
            .min_prefix(9)
            .max_prefix(8)
            .build()
            .is_err()
    );
    assert!(
        Ipv4NetworkFormat::builder()
            .min_prefix(8)
            .max_prefix(8)
            .build()
            .is_ok()
    );
    assert!(Ipv4NetworkFormat::builder().within(&[]).build().is_err());
}

#[test]
fn reference_formats_hold_the_schemes_folded_in_order_and_once() {
    let texts = [
        "http://a/",
        "HTTPS://a/",
        "ftp://a",
        "/a",
        "mailto:a@b",
        "a b",
    ];
    let answer = |format: &IriFormat, text: &str| format!("{:?}", format.read(text));
    let a = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .schemes(&["http", "https"])
        .build()
        .unwrap();
    let b = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .schemes(&["HTTPS", "Http", "http"])
        .build()
        .unwrap();
    same(&a, &b, answer, &texts);
    // The grammar is part of what a format is.
    let iri = IriFormat::builder()
        .schemes(&["http", "https"])
        .build()
        .unwrap();
    assert_ne!(a, iri);
    // The defaults: no least length, the greatest of 8,192, relative references, a fragment.
    let defaults = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .min_length(0)
        .max_length(8192)
        .refuse_relative(false)
        .refuse_fragment(false)
        .build()
        .unwrap();
    same(&defaults, &IriFormat::new(IriGrammar::Uri), answer, &texts);
    assert_ne!(IriFormat::new(IriGrammar::Uri), IriFormat::STANDARD);
    assert_ne!(
        IriFormat::builder()
            .grammar(IriGrammar::Uri)
            .refuse_relative(true)
            .build()
            .unwrap(),
        IriFormat::new(IriGrammar::Uri)
    );
    assert!(
        IriFormat::builder()
            .grammar(IriGrammar::Uri)
            .schemes(&[])
            .build()
            .is_err()
    );
    let upper = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .max_length(65536)
        .build()
        .unwrap();
    assert_ne!(upper, IriFormat::new(IriGrammar::Uri));
}

#[test]
fn formats_that_hold_no_list_are_equal_when_their_options_are() {
    let name = |refuse| {
        HostNameFormat::builder()
            .refuse_idn(refuse)
            .build()
            .unwrap()
    };
    assert_eq!(name(false), HostNameFormat::STANDARD);
    assert_ne!(name(true), HostNameFormat::STANDARD);
    let port = HostPortFormat::builder()
        .refuse_idn(false)
        .refuse_no_port(false)
        .min_port(0)
        .max_port(65535)
        .build()
        .unwrap();
    assert_eq!(port, HostPortFormat::STANDARD);
    assert_ne!(
        HostPortFormat::builder().min_port(1).build().unwrap(),
        HostPortFormat::STANDARD
    );
    assert!(
        HostPortFormat::builder()
            .min_port(2)
            .max_port(1)
            .build()
            .is_err()
    );
    let mailbox = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .min_length(0)
        .max_length(1024)
        .allow_internationalized(false)
        .build()
        .unwrap();
    let plain = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .build()
        .unwrap();
    assert_eq!(mailbox, plain);
    assert_ne!(plain, MailboxFormat::STANDARD);
    // `false` is a default for a mailbox, and is the format that no option makes.
    assert_eq!(
        MailboxFormat::builder()
            .allow_dot_atom_domain(false)
            .allow_internationalized(false)
            .build()
            .unwrap(),
        MailboxFormat::STANDARD
    );
    let template = UriTemplateFormat::builder()
        .min_length(0)
        .max_length(8192)
        .max_level(4)
        .build()
        .unwrap();
    assert_eq!(template, UriTemplateFormat::STANDARD);
    assert_ne!(
        UriTemplateFormat::builder().max_level(3).build().unwrap(),
        UriTemplateFormat::STANDARD
    );
    assert!(UriTemplateFormat::builder().max_level(0).build().is_err());
    assert!(UriTemplateFormat::builder().max_level(5).build().is_err());
    // They are values of a set.
    let set: HashSet<_> = [name(false), HostNameFormat::STANDARD, name(true)].into();
    assert_eq!(set.len(), 2);
}

/// A format made of options is a value that a program holds in a `static`, where it has no list.
#[test]
fn a_format_of_no_list_is_made_in_a_static() {
    static NAMES: HostNameFormat = match HostNameFormat::builder().refuse_idn(true).build() {
        Ok(parser) => parser,
        Err(_) => panic!("options that admit something"),
    };
    static PORTS: HostPortFormat = match HostPortFormat::builder().min_port(1024).build() {
        Ok(parser) => parser,
        Err(_) => panic!("options that admit something"),
    };
    static TEMPLATES: UriTemplateFormat = match UriTemplateFormat::builder().max_level(2).build() {
        Ok(parser) => parser,
        Err(_) => panic!("options that admit something"),
    };
    static MAILBOXES: MailboxFormat =
        match MailboxFormat::builder().allow_dot_atom_domain(true).build() {
            Ok(parser) => parser,
            Err(_) => panic!("options that admit something"),
        };
    assert!(NAMES.is_valid("example.com") && !NAMES.is_valid("b\u{fc}cher.example"));
    assert!(PORTS.is_valid("a:2000") && !PORTS.is_valid("a:80"));
    assert!(TEMPLATES.is_valid("{+a}") && !TEMPLATES.is_valid("{?a}"));
    assert!(MAILBOXES.is_valid("a@localhost"));
}

/// A network is no subnet of either half of itself, so the halves in a `within` of a network parser
/// are not the network. In `excluding`, and in an address parser, they are.
#[test]
fn the_halves_of_a_network_are_the_network_where_the_option_asks_for_overlap_or_an_address() {
    let halves = v4("10.0.0.0/8").halves().unwrap();
    let within = Ipv4NetworkFormat::builder()
        .within(&[halves.0, halves.1])
        .build()
        .unwrap();
    assert!(!within.is_valid("10.0.0.0/8"));
    assert!(within.is_valid("10.0.0.0/9") && within.is_valid("10.200.0.0/16"));
    let whole = Ipv4NetworkFormat::builder()
        .within(&[v4("10.0.0.0/8")])
        .build()
        .unwrap();
    assert!(whole.is_valid("10.0.0.0/8"));
    assert_ne!(within, whole);
    let excluding = Ipv4NetworkFormat::builder()
        .excluding(&[halves.0, halves.1])
        .build()
        .unwrap();
    let excluding_whole = Ipv4NetworkFormat::builder()
        .excluding(&[v4("10.0.0.0/8")])
        .build()
        .unwrap();
    assert_eq!(excluding, excluding_whole);
    for text in [
        "10.0.0.0/8",
        "10.0.0.0/7",
        "10.5.0.0/16",
        "11.0.0.0/8",
        "0.0.0.0/0",
    ] {
        assert_eq!(
            excluding.is_valid(text),
            excluding_whole.is_valid(text),
            "{text}"
        );
    }
}

#[test]
fn a_network_that_another_holds_is_dropped_whichever_starts_with_it() {
    // The wider network is kept where two start together, whatever order they are given in.
    for list in [
        [v4("10.0.0.0/16"), v4("10.0.0.0/8")],
        [v4("10.0.0.0/8"), v4("10.0.0.0/16")],
    ] {
        let parser = Ipv4AddressFormat::builder().within(&list).build().unwrap();
        assert!(parser.is_valid("10.200.0.1"));
        assert!(!parser.is_valid("11.0.0.1"));
        let wide = Ipv4AddressFormat::builder()
            .within(&[v4("10.0.0.0/8")])
            .build()
            .unwrap();
        assert_eq!(parser, wide);
    }
}
