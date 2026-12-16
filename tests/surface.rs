//! The public surface: what a program may rely on of the types.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Debug, Display};
use std::hash::Hash;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::str::FromStr;

use ltr8_internet::{
    AddressConstraint, AddressParserError, AddressReason, BuildError, EuiError, EuiReason,
    ExpansionError, ExpansionReason, Host, HostError, HostKind, HostName, HostNameConstraint,
    HostNameParser, HostNameParserBuilder, HostNameParserError, HostNameReason, HostPort,
    HostPortConstraint, HostPortParser, HostPortParserBuilder, HostPortParserError, HostPortReason,
    HostReason, IdnaProperty, Ipv4AddressParser, Ipv4AddressParserBuilder, Ipv4Network,
    Ipv4NetworkParser, Ipv4NetworkParserBuilder, Ipv6AddressParser, Ipv6AddressParserBuilder,
    Ipv6Network, Ipv6NetworkParser, Ipv6NetworkParserBuilder, Iri, IriConstraint, IriParser,
    IriParserBuilder, IriParserError, IriReason, Mailbox, MailboxConstraint, MailboxParser,
    MailboxParserBuilder, MailboxParserError, MailboxReason, NetworkConstraint, NetworkParserError,
    NetworkReason, PrefixLengthError, PunycodeError, PunycodeReason, UriTemplate,
    UriTemplateConstraint, UriTemplateParser, UriTemplateParserBuilder, UriTemplateParserError,
    UriTemplateReason, Value, Variables,
};

fn everywhere<T: Send + Sync + Unpin + UnwindSafe + RefUnwindSafe + Debug>() {}

#[test]
fn the_types_are_send_sync_unwind_safe_and_debug() {
    everywhere::<HostName>();
    everywhere::<HostNameParser>();
    everywhere::<HostNameParserBuilder>();
    everywhere::<Host>();
    everywhere::<HostPort>();
    everywhere::<HostPortParser>();
    everywhere::<HostPortParserBuilder>();
    everywhere::<Mailbox>();
    everywhere::<MailboxParser>();
    everywhere::<MailboxParserBuilder>();
    everywhere::<Iri>();
    everywhere::<IriParser>();
    everywhere::<IriParserBuilder>();
    everywhere::<UriTemplate>();
    everywhere::<UriTemplateParser>();
    everywhere::<UriTemplateParserBuilder>();
    everywhere::<Variables<'static>>();
    everywhere::<Value>();
    everywhere::<Ipv4Network>();
    everywhere::<Ipv6Network>();
    everywhere::<Ipv4AddressParser>();
    everywhere::<Ipv6AddressParser>();
    everywhere::<Ipv4AddressParserBuilder>();
    everywhere::<Ipv6AddressParserBuilder>();
    everywhere::<Ipv4NetworkParser>();
    everywhere::<Ipv6NetworkParser>();
    everywhere::<Ipv4NetworkParserBuilder>();
    everywhere::<Ipv6NetworkParserBuilder>();
    everywhere::<BuildError>();
    everywhere::<PrefixLengthError>();
    everywhere::<IdnaProperty>();
    everywhere::<HostKind>();
}

fn copy_eq_hash<T: Copy + Eq + Hash>() {}

#[test]
fn every_refusal_and_reason_is_copy_eq_and_hash() {
    copy_eq_hash::<AddressParserError>();
    copy_eq_hash::<AddressReason>();
    copy_eq_hash::<AddressConstraint>();
    copy_eq_hash::<NetworkParserError>();
    copy_eq_hash::<NetworkReason>();
    copy_eq_hash::<NetworkConstraint>();
    copy_eq_hash::<EuiError>();
    copy_eq_hash::<EuiReason>();
    copy_eq_hash::<HostNameParserError>();
    copy_eq_hash::<HostNameReason>();
    copy_eq_hash::<HostNameConstraint>();
    copy_eq_hash::<HostError>();
    copy_eq_hash::<HostReason>();
    copy_eq_hash::<HostPortParserError>();
    copy_eq_hash::<HostPortReason>();
    copy_eq_hash::<HostPortConstraint>();
    copy_eq_hash::<MailboxParserError>();
    copy_eq_hash::<MailboxReason>();
    copy_eq_hash::<MailboxConstraint>();
    copy_eq_hash::<IriParserError>();
    copy_eq_hash::<IriReason>();
    copy_eq_hash::<IriConstraint>();
    copy_eq_hash::<UriTemplateParserError>();
    copy_eq_hash::<UriTemplateReason>();
    copy_eq_hash::<UriTemplateConstraint>();
    copy_eq_hash::<ExpansionError>();
    copy_eq_hash::<ExpansionReason>();
    copy_eq_hash::<PunycodeError>();
    copy_eq_hash::<PunycodeReason>();
    copy_eq_hash::<BuildError>();
    copy_eq_hash::<PrefixLengthError>();
    copy_eq_hash::<HostKind>();
    copy_eq_hash::<IdnaProperty>();
}

#[test]
fn a_parser_that_holds_no_list_is_copy_and_one_that_holds_one_is_clone() {
    copy_eq_hash::<HostNameParser>();
    copy_eq_hash::<HostPortParser>();
    copy_eq_hash::<MailboxParser>();
    copy_eq_hash::<UriTemplateParser>();
    copy_eq_hash::<HostNameParserBuilder>();
    copy_eq_hash::<HostPortParserBuilder>();
    copy_eq_hash::<MailboxParserBuilder>();
    copy_eq_hash::<UriTemplateParserBuilder>();
    fn clone_eq_hash<T: Clone + Eq + Hash>() {}
    clone_eq_hash::<IriParser>();
    clone_eq_hash::<Ipv4AddressParser>();
    clone_eq_hash::<Ipv6AddressParser>();
    clone_eq_hash::<Ipv4NetworkParser>();
    clone_eq_hash::<Ipv6NetworkParser>();
    // A network is a value of two numbers.
    copy_eq_hash::<Ipv4Network>();
    copy_eq_hash::<Ipv6Network>();
}

fn error<T: Error + Display + Debug + Send + Sync + 'static>() {}

#[test]
fn every_error_is_an_error() {
    error::<AddressParserError>();
    error::<NetworkParserError>();
    error::<EuiError>();
    error::<HostNameParserError>();
    error::<HostError>();
    error::<HostPortParserError>();
    error::<MailboxParserError>();
    error::<IriParserError>();
    error::<UriTemplateParserError>();
    error::<ExpansionError>();
    error::<PunycodeError>();
    error::<BuildError>();
    error::<PrefixLengthError>();
}

fn value<T: Clone + Eq + Hash + Display + FromStr>() {}

#[test]
fn a_value_is_a_value_that_is_written_and_read() {
    value::<HostName>();
    value::<Host>();
    value::<HostPort>();
    value::<Mailbox>();
    value::<Ipv4Network>();
    value::<Ipv6Network>();
    fn written<T: Clone + Eq + Hash + Display>() {}
    written::<Iri>();
    written::<UriTemplate>();
}

/// The reads give a `Result` of the value and of the one error type, which is not wrapped, from a
/// `str`, from octets and from an owned text, and a question of whether gives a `bool`.
#[test]
fn a_read_gives_the_value_or_the_error_itself() {
    let _: Result<HostName, HostNameParserError> = HostName::parse("a");
    let _: Result<HostName, HostNameParserError> = HostName::parse(b"a");
    let _: Result<HostName, HostNameParserError> = HostName::parse(&String::from("a"));
    let _: Result<HostName, HostNameParserError> = HostName::parse(&vec![b'a']);
    let _: Result<HostName, HostNameParserError> = "a".parse::<HostName>();
    let _: Result<Host, HostError> = Host::parse("a");
    let _: Result<HostPort, HostPortParserError> = HostPort::parse("a:1");
    let _: Result<Mailbox, MailboxParserError> = Mailbox::parse("a@b");
    let _: Result<Iri, IriParserError> = Iri::parse_uri("a");
    let _: Result<Iri, IriParserError> = Iri::parse_iri("a");
    let _: Result<UriTemplate, UriTemplateParserError> = UriTemplate::parse("a");
    let _: Result<std::net::Ipv4Addr, AddressParserError> = ltr8_internet::parse_ipv4("1.2.3.4");
    let _: Result<std::net::Ipv6Addr, AddressParserError> = ltr8_internet::parse_ipv6("::");
    let _: Result<Ipv4Network, NetworkParserError> = Ipv4Network::parse("1.2.3.4/32");
    let _: Result<[u8; 6], EuiError> = ltr8_internet::parse_eui48("00-00-00-00-00-00");
    let _: Result<[u8; 8], EuiError> = ltr8_internet::parse_eui64("00-00-00-00-00-00-00-00");
    let _: Result<String, PunycodeError> = ltr8_internet::decode_punycode("a-");
    let _: Result<String, PunycodeError> = ltr8_internet::encode_punycode("a");
    let _: Result<Ipv4NetworkParser, BuildError> = Ipv4NetworkParser::builder().build();
    let _: bool = HostName::is_valid("a");
    let _: bool = Iri::is_uri("a");
    let _: bool = HostNameParser::ANY.is_valid(b"a");
    let _: Option<HostNameConstraint> =
        HostNameParser::ANY.violation(&HostName::parse("a").unwrap());
    let _: Option<IriConstraint> = IriParser::URI.violation(&Iri::parse_uri("a").unwrap());
    // The addresses are the host's own types.
    let _: std::net::Ipv4Addr = Ipv4Network::parse("1.2.3.4/8").unwrap().address();
    let _: std::net::Ipv6Addr = Ipv6Network::parse("::/8").unwrap().address();
    let _: u8 = Ipv6Network::parse("::/8").unwrap().prefix_length();
}

/// A reference's parts are slices of its text, and a template's names are slices of its.
#[test]
fn the_parts_of_a_value_are_borrowed_from_it() {
    let iri = Iri::parse_uri("http://u@h:80/p?q#f").unwrap();
    let _: Option<&str> = iri.scheme();
    let _: Option<&str> = iri.userinfo();
    let _: Option<&str> = iri.host();
    let _: Option<HostKind> = iri.host_kind();
    let _: Option<&str> = iri.port();
    let _: &str = iri.path();
    let _: Option<&str> = iri.query();
    let _: Option<&str> = iri.fragment();
    let _: &str = iri.as_ref();
    let template = UriTemplate::parse("{a}{b}").unwrap();
    let mut names: Variables<'_> = template.variables();
    assert_eq!(names.len(), 2);
    assert_eq!(names.next(), Some("a"));
    assert_eq!(names.next(), Some("b"));
    assert_eq!(names.next(), None);
    assert_eq!(names.next(), None);
}

/// A parser that holds no list is made in a `const`, and the options that make one are named in
/// the order of a builder's methods.
#[test]
fn a_parser_of_no_list_is_a_constant() {
    const HOST: HostNameParser = HostNameParser::ANY;
    const PORT: HostPortParser = HostPortParser::ANY;
    const MAILBOX: MailboxParser = MailboxParser::ANY;
    const TEMPLATE: UriTemplateParser = UriTemplateParser::ANY;
    assert!(
        HOST.is_valid("a")
            && PORT.is_valid("a")
            && MAILBOX.is_valid("a@b")
            && TEMPLATE.is_valid("a")
    );
    let built = const {
        HostPortParser::builder()
            .min_port(1)
            .max_port(2)
            .allow_no_port(false)
    };
    assert!(built.build().is_ok());
}

/// A host's IDNA property and its version of Unicode are ones that a program can ask.
#[test]
fn the_idna_property_of_a_character_and_the_version_are_asked() {
    assert_eq!(ltr8_internet::idna_property('a'), IdnaProperty::PValid);
    assert_eq!(ltr8_internet::idna_property('A'), IdnaProperty::Disallowed);
    assert_eq!(
        ltr8_internet::idna_property('\u{200d}'),
        IdnaProperty::ContextJ
    );
    assert_eq!(
        ltr8_internet::idna_property('\u{b7}'),
        IdnaProperty::ContextO
    );
    assert_eq!(
        ltr8_internet::idna_property('\u{378}'),
        IdnaProperty::Unassigned
    );
    let version = ltr8_internet::idna_unicode_version();
    assert!(version.split('.').count() >= 2, "{version}");
    assert!(
        version.split('.').all(|part| part.parse::<u32>().is_ok()),
        "{version}"
    );
    assert_eq!(IdnaProperty::PValid.name(), "PVALID");
}

/// The library depends on ltr8-unicode-units and on ltr8-unicode-identifier, and on what they
/// bring, and on nothing else. The second is a commit of its repository until it is released.
/// ltr8-unicode-units brings nothing.
#[test]
fn the_library_depends_on_the_ltr8_unicode_libraries_and_what_they_bring_alone() {
    let manifest = include_str!("../Cargo.toml");
    assert!(!manifest.contains("[build-dependencies"));
    let section = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .expect("a dependencies section");
    let lines: Vec<&str> = section
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0], "ltr8-unicode-units = \"1.0\"");
    assert!(
        lines[1].starts_with("ltr8-unicode-identifier = "),
        "{lines:?}"
    );
    assert!(lines[1].contains("rev = \""), "{lines:?}");
    // The lock lists dev-dependencies too, which are the one that reads the suite and what it
    // brings. What the dependency brings is what the lock gives for it.
    let lock = include_str!("../Cargo.lock");
    let dependencies = |name: &str| -> BTreeSet<String> {
        let first = lock.find(&format!("name = \"{name}\"\n")).unwrap();
        let block = &lock[first..];
        let block = &block[..block.find("\n\n").unwrap_or(block.len())];
        block
            .lines()
            .skip_while(|line| !line.starts_with("dependencies"))
            .skip(1)
            .take_while(|line| *line != "]")
            .map(|line| {
                line.trim()
                    .trim_matches(|c| c == '"' || c == ',')
                    .to_owned()
            })
            .collect()
    };
    let ours = dependencies("ltr8-internet");
    assert_eq!(
        ours,
        BTreeSet::from([
            "ltr8-unicode-identifier".to_owned(),
            "ltr8-unicode-units".to_owned(),
            "serde_json".to_owned()
        ])
    );
    let mut brought = BTreeSet::new();
    let mut open = vec![
        "ltr8-unicode-identifier".to_owned(),
        "ltr8-unicode-units".to_owned(),
    ];
    while let Some(name) = open.pop() {
        for dependency in dependencies(&name) {
            if brought.insert(dependency.clone()) {
                open.push(dependency);
            }
        }
    }
    let allowed: BTreeSet<String> = ["unicode-normalization", "tinyvec", "tinyvec_macros"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(
        brought.is_subset(&allowed),
        "the dependency brings {brought:?}"
    );
    assert!(brought.contains("unicode-normalization"));
    assert!(dependencies("ltr8-unicode-units").is_empty());
}

#[test]
fn the_library_forbids_unsafe_code_by_its_own_line() {
    let lib = include_str!("../src/lib.rs");
    assert!(lib.lines().any(|line| line == "#![forbid(unsafe_code)]"));
    assert!(lib.lines().any(|line| line == "#![no_std]"));
    // Nothing of the standard library is used outside a test: the crate builds for a target that
    // has none, which CI does.
    for file in [
        include_str!("../src/address.rs"),
        include_str!("../src/error.rs"),
        include_str!("../src/eui.rs"),
        include_str!("../src/host.rs"),
        include_str!("../src/host_name.rs"),
        include_str!("../src/host_port.rs"),
        include_str!("../src/idna.rs"),
        include_str!("../src/iri.rs"),
        include_str!("../src/mailbox.rs"),
        include_str!("../src/network.rs"),
        include_str!("../src/punycode.rs"),
        include_str!("../src/template.rs"),
    ] {
        let code = file
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"));
        // A unit test may use it, which is after the module `tests`, and none of these has one.
        assert!(
            code.clone().all(|line| !line.contains("std::")),
            "a file of the library names std: {:?}",
            code.filter(|line| line.contains("std::"))
                .collect::<Vec<_>>()
        );
    }
}
