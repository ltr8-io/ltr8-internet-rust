//! The length of a text: the default of each type that has a variable length, the upper bound that
//! a caller may raise it to, and what a limit is made of.

use ltr8_internet::{
    HostName, HostNameError, HostNameReason, Iri, IriConstraint, IriError, IriParser, Mailbox,
    MailboxConstraint, MailboxError, MailboxParser, PunycodeError, PunycodeReason, UriTemplate,
    UriTemplateConstraint, UriTemplateError, UriTemplateParser, decode_punycode, encode_punycode,
};

/// A reference of exactly this many octets, which is a path of one letter.
fn reference(length: usize) -> String {
    format!("s:/{}", "a".repeat(length - 3))
}

#[test]
fn a_reference_is_read_to_8192_octets_and_to_65536_where_a_caller_raises_it() {
    for read in [Iri::parse_uri, Iri::parse_iri] {
        assert!(read(&reference(8192)).is_ok());
        assert!(matches!(
            read(&reference(8193)),
            Err(IriError::Constraint {
                constraint: IriConstraint::MaxLength,
                ..
            })
        ));
    }
    let raised = IriParser::uri_builder().max_length(65536).build().unwrap();
    assert!(raised.is_valid(&reference(65536)));
    assert!(!raised.is_valid(&reference(65537)));
    assert!(IriParser::uri_builder().max_length(65537).build().is_err());
    assert!(
        IriParser::iri_builder()
            .max_length(usize::MAX)
            .build()
            .is_err()
    );
    // A length is of the text as written, in octets of UTF-8.
    let two = format!("s:/{}", "\u{e9}".repeat(4094));
    assert_eq!(two.len(), 3 + 8188);
    assert!(IriParser::IRI.is_valid(&two));
    let over = format!("s:/{}", "\u{e9}".repeat(4096));
    assert!(matches!(
        IriParser::IRI.parse(&over),
        Err(IriError::Constraint {
            constraint: IriConstraint::MaxLength,
            ..
        })
    ));
    // A `%C3%A9` is six.
    let encoded = format!("s:/{}", "%C3%A9".repeat(1364));
    assert_eq!(encoded.len(), 3 + 8184);
    assert!(Iri::is_uri(&encoded));
    assert!(!Iri::is_uri(&format!("{encoded}%C3%A9")));
    // The empty text is a reference, and so a maximum of 0 admits it and nothing else.
    let none = IriParser::uri_builder().max_length(0).build().unwrap();
    assert!(none.is_valid(""));
    assert!(!none.is_valid("a"));
    // A least length refuses a short text, and the least above the greatest makes no parser.
    let least = IriParser::uri_builder().min_length(5).build().unwrap();
    assert!(!least.is_valid("a:b"));
    assert!(least.is_valid("a:bcd"));
    assert!(IriParser::uri_builder().min_length(8193).build().is_err());
    assert!(
        IriParser::uri_builder()
            .min_length(10)
            .max_length(9)
            .build()
            .is_err()
    );
    assert!(
        IriParser::uri_builder()
            .min_length(9)
            .max_length(9)
            .build()
            .is_ok()
    );
}

#[test]
fn a_template_is_read_to_8192_octets_and_to_65536_where_a_caller_raises_it() {
    let template = |length: usize| format!("{{a}}{}", "b".repeat(length - 3));
    assert!(UriTemplate::parse(&template(8192)).is_ok());
    assert!(matches!(
        UriTemplate::parse(&template(8193)),
        Err(UriTemplateError::Constraint {
            constraint: UriTemplateConstraint::MaxLength,
            ..
        })
    ));
    let raised = UriTemplateParser::builder()
        .max_length(65536)
        .build()
        .unwrap();
    assert!(raised.is_valid(&template(65536)));
    assert!(!raised.is_valid(&template(65537)));
    assert!(
        UriTemplateParser::builder()
            .max_length(65537)
            .build()
            .is_err()
    );
    let none = UriTemplateParser::builder().max_length(0).build().unwrap();
    assert!(none.is_valid("") && !none.is_valid("a"));
    assert!(
        UriTemplateParser::builder()
            .min_length(8193)
            .build()
            .is_err()
    );
    // Names are at most as many as the text, and the places of them are held in 16 bits at the
    // greatest length: 65536 octets of one letter names, which is `{a,a,a,...}`.
    let many = format!("{{{}}}", ["a"; 32767].join(","));
    assert_eq!(many.len(), 65535);
    let parsed = raised.parse(&many).unwrap();
    assert_eq!(parsed.variables().collect::<Vec<_>>(), ["a"]);
    let last = format!("{{{}b}}", "a,".repeat(32766));
    let parsed = raised.parse(&last).unwrap();
    assert_eq!(parsed.variables().count(), 2);
    assert_eq!(parsed.variables().last(), Some("b"));
}

#[test]
fn a_mailbox_of_any_dot_atom_domain_is_read_to_1024_octets_and_to_8192_raised() {
    let any = MailboxParser::builder()
        .allow_dot_atom_domain(true)
        .build()
        .unwrap();
    let mailbox = |length: usize| format!("a@{}", "b".repeat(length - 2));
    assert!(any.is_valid(&mailbox(1024)));
    assert!(matches!(
        any.parse(&mailbox(1025)),
        Err(MailboxError::Constraint {
            constraint: MailboxConstraint::MaxLength,
            ..
        })
    ));
    let raised = MailboxParser::builder()
        .allow_dot_atom_domain(true)
        .max_length(8192)
        .build()
        .unwrap();
    assert!(raised.is_valid(&mailbox(8192)));
    assert!(!raised.is_valid(&mailbox(8193)));
    assert!(
        MailboxParser::builder()
            .allow_dot_atom_domain(true)
            .max_length(8193)
            .build()
            .is_err()
    );
    assert!(
        MailboxParser::builder()
            .allow_dot_atom_domain(true)
            .max_length(0)
            .build()
            .is_err()
    );
    assert!(
        MailboxParser::builder()
            .allow_dot_atom_domain(true)
            .max_length(1)
            .build()
            .is_ok()
    );
    // A length without the option that reads by it makes no parser, and the standard's own limits
    // bound a mailbox otherwise: 64 octets of local part, and a host name.
    assert!(MailboxParser::builder().max_length(10).build().is_err());
    assert!(MailboxParser::builder().min_length(1).build().is_err());
    assert!(MailboxParser::builder().min_length(0).build().is_err());
    assert!(
        MailboxParser::builder()
            .allow_dot_atom_domain(false)
            .max_length(10)
            .build()
            .is_err()
    );
    assert!(Mailbox::is_valid(&format!(
        "{}@example.com",
        "a".repeat(64)
    )));
    assert!(!Mailbox::is_valid(&format!(
        "{}@example.com",
        "a".repeat(65)
    )));
    let long_local = Mailbox::parse(&format!("{}@example.com", "a".repeat(65)));
    assert!(matches!(
        long_local,
        Err(MailboxError::Syntax { index: None, .. })
    ));
    // The length is judged first, whatever else is wrong.
    assert!(matches!(
        any.parse(&format!("@@@{}", "\u{0}".repeat(2000))),
        Err(MailboxError::Constraint {
            constraint: MailboxConstraint::MaxLength,
            ..
        })
    ));
    let least = MailboxParser::builder()
        .allow_dot_atom_domain(true)
        .min_length(8)
        .build()
        .unwrap();
    assert!(matches!(
        least.parse("a@b"),
        Err(MailboxError::Constraint {
            constraint: MailboxConstraint::MinLength,
            ..
        })
    ));
    assert!(matches!(
        least.parse("a@@"),
        Err(MailboxError::Constraint {
            constraint: MailboxConstraint::MinLength,
            ..
        })
    ));
}

#[test]
fn punycode_is_held_to_256_octets_read_and_written() {
    let text = |length: usize| "a".repeat(length - 1) + "-";
    // 256 octets of a text of ASCII: the 255 basic code points and a delimiter.
    assert_eq!(decode_punycode(&text(256)).unwrap(), "a".repeat(255));
    let refused = decode_punycode(&text(257)).unwrap_err();
    assert!(matches!(
        refused,
        PunycodeError::Syntax {
            reason: PunycodeReason::TooLong,
            index: Some(0),
            ..
        }
    ));
    // Judged before any character is read: the text of 257 is refused for its length alone.
    assert!(matches!(
        decode_punycode(&"\u{e9}".repeat(200)).unwrap_err(),
        PunycodeError::Syntax {
            reason: PunycodeReason::TooLong,
            index: Some(0),
            ..
        }
    ));
    // Written: 256 code points of ASCII make 256 and a delimiter, which is one over.
    assert_eq!(encode_punycode(&"a".repeat(255)).unwrap().len(), 256);
    let refused = encode_punycode(&"a".repeat(256)).unwrap_err();
    assert!(matches!(
        refused,
        PunycodeError::Syntax {
            reason: PunycodeReason::TooLong,
            index: None,
            ..
        }
    ));
    assert!(matches!(
        encode_punycode(&"\u{e9}".repeat(5000)).unwrap_err(),
        PunycodeError::Syntax {
            reason: PunycodeReason::TooLong,
            index: None,
            ..
        }
    ));
}

#[test]
fn a_host_name_is_held_to_63_octets_a_label_and_253_a_name() {
    let name = |labels: &[usize]| {
        labels
            .iter()
            .map(|&length| "a".repeat(length))
            .collect::<Vec<_>>()
            .join(".")
    };
    assert!(HostName::is_valid(&name(&[63])));
    assert!(matches!(
        HostName::parse(&name(&[64])),
        Err(HostNameError::Syntax {
            reason: HostNameReason::LabelTooLong,
            index: Some(0),
            ..
        })
    ));
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
    assert!(HostName::is_valid(&name(&[63, 63, 63, 61])));
    assert!(matches!(
        HostName::parse(&name(&[63, 63, 63, 62])),
        Err(HostNameError::Syntax {
            reason: HostNameReason::NameTooLong,
            index: None,
            ..
        })
    ));
    // The limits are of the A-labels: a label of 50 `\u{fc}` is 4 + 50 + a few octets as one, and
    // a name is refused where its A-labels pass 253 and not where its U-labels do.
    let label = "\u{fc}".repeat(50);
    let mut labels = vec![label.clone()];
    loop {
        let name = labels.join(".");
        match HostName::parse(&name) {
            Ok(parsed) => {
                assert!(parsed.ascii().len() <= 253);
                assert!(
                    parsed.unicode().len() > 100 || labels.len() < 3,
                    "{}",
                    labels.len()
                );
                labels.push(label.clone());
            }
            Err(HostNameError::Syntax {
                reason: HostNameReason::NameTooLong,
                index: None,
                ..
            }) => {
                break;
            }
            Err(other) => panic!("{other:?}"),
        }
    }
    let name = labels[..labels.len() - 1].join(".");
    let parsed = HostName::parse(&name).unwrap();
    assert!(parsed.ascii().len() > 253 - 56 && parsed.ascii().len() <= 253);
    assert!(
        parsed.unicode().len() > 253,
        "the name is longer as U-labels"
    );
}
