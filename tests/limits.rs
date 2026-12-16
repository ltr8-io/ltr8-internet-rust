//! The length of a text: the default of each type that has a variable length, the upper bound that
//! a caller may raise it to, and what a limit is made of.

use ltr8_internet::{
    HostName, HostNameParserError, HostNameReason, Iri, IriConstraint, IriParser, IriParserError,
    Mailbox, MailboxConstraint, MailboxParser, MailboxParserError, PunycodeError, PunycodeLimit,
    UriTemplate, UriTemplateConstraint, UriTemplateParser, UriTemplateParserError, decode_punycode,
    encode_punycode,
};

/// A reference of exactly this many octets, which is a path of one letter.
fn reference(length: usize) -> String {
    format!("s:/{}", "a".repeat(length - 3))
}

#[test]
fn a_reference_is_read_to_8192_code_points_and_to_65536_where_a_caller_raises_it() {
    for read in [Iri::parse_uri, Iri::parse_iri] {
        assert!(read(&reference(8192)).is_ok());
        assert!(matches!(
            read(&reference(8193)),
            Err(IriParserError::Constraint {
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
    // A length is of the text as written, in code points: at 8,192, one under and one over, with
    // characters of two, three and four octets.
    for unit in ["\u{e9}", "\u{20ac}", "\u{1f600}"] {
        for (count, fits) in [(8191, true), (8192, true), (8193, false)] {
            let text = format!("s:/{}", unit.repeat(count - 3));
            assert_eq!(
                IriParser::IRI.is_valid(&text),
                fits,
                "{} octets of {unit}",
                text.len()
            );
            let verdict = IriParser::IRI.parse(&text);
            assert_eq!(
                matches!(
                    verdict,
                    Err(IriParserError::Constraint {
                        constraint: IriConstraint::MaxLength,
                        ..
                    })
                ),
                !fits
            );
        }
    }
    // An ill-formed subpart is one code point, whatever its octets: `E2 82` and `F0 9F 98` are
    // one each, and a count of one for each octet would refuse them.
    let ill_formed = |bad: &[u8], count: usize| {
        let mut text = b"s:/".to_vec();
        for _ in 0..count - 3 {
            text.extend_from_slice(bad);
        }
        text
    };
    for bad in [&[0xE2u8, 0x82][..], &[0xF0, 0x9F, 0x98]] {
        let at = IriParser::IRI.parse(&ill_formed(bad, 8192));
        assert!(
            !matches!(
                at,
                Err(IriParserError::Constraint {
                    constraint: IriConstraint::MaxLength,
                    ..
                })
            ),
            "{bad:02x?} at 8192"
        );
        assert!(matches!(
            IriParser::IRI.parse(&ill_formed(bad, 8193)),
            Err(IriParserError::Constraint {
                constraint: IriConstraint::MaxLength,
                ..
            })
        ));
    }
    // The least is of code points too: three of two octets are not shorter than 3.
    let least = IriParser::iri_builder().min_length(3).build().unwrap();
    assert!(least.is_valid("\u{e9}\u{e9}\u{e9}"));
    assert!(!least.is_valid("\u{e9}\u{e9}"));
    assert!(matches!(
        least.parse(&[0xE2u8, 0x82][..]),
        Err(IriParserError::Constraint {
            constraint: IriConstraint::MinLength,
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
fn a_template_is_read_to_8192_code_points_and_to_65536_where_a_caller_raises_it() {
    let template = |length: usize| format!("{{a}}{}", "b".repeat(length - 3));
    assert!(UriTemplate::parse(&template(8192)).is_ok());
    assert!(matches!(
        UriTemplate::parse(&template(8193)),
        Err(UriTemplateParserError::Constraint {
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
    // A length is of code points: 65,536 of four octets are 262,144 octets, and a name starts
    // beyond 16 bits of them.
    let wide = |count: usize| format!("{}{{a}}", "\u{1f600}".repeat(count - 3));
    let parsed = raised.parse(&wide(65536)).unwrap();
    assert_eq!(parsed.variables().collect::<Vec<_>>(), ["a"]);
    assert!(!raised.is_valid(&wide(65537)));
    assert!(UriTemplate::parse(&wide(8192)).is_ok());
    assert!(matches!(
        UriTemplate::parse(&wide(8193)),
        Err(UriTemplateParserError::Constraint {
            constraint: UriTemplateConstraint::MaxLength,
            ..
        })
    ));
    // Names are at most as many as the text: 65536 octets of one letter names, which is
    // `{a,a,a,...}`.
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
fn a_mailbox_of_any_dot_atom_domain_is_read_to_1024_code_points_and_to_8192_raised() {
    let any = MailboxParser::builder()
        .allow_dot_atom_domain(true)
        .build()
        .unwrap();
    let mailbox = |length: usize| format!("a@{}", "b".repeat(length - 2));
    assert!(any.is_valid(&mailbox(1024)));
    assert!(matches!(
        any.parse(&mailbox(1025)),
        Err(MailboxParserError::Constraint {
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
        Err(MailboxParserError::Syntax { index: None, .. })
    ));
    // The length is judged first, whatever else is wrong.
    assert!(matches!(
        any.parse(&format!("@@@{}", "\u{0}".repeat(2000))),
        Err(MailboxParserError::Constraint {
            constraint: MailboxConstraint::MaxLength,
            ..
        })
    ));
    // The length is of code points: at 1,024, one under and one over, with characters of two,
    // three and four octets, and a minimum that counts the same.
    let wide = MailboxParser::builder()
        .allow_dot_atom_domain(true)
        .allow_internationalized(true)
        .min_length(4)
        .build()
        .unwrap();
    for unit in ["\u{e9}", "\u{20ac}", "\u{1f600}"] {
        for (count, fits) in [(1023, true), (1024, true), (1025, false)] {
            let text = format!("a@{}", unit.repeat(count - 2));
            assert_eq!(
                wide.is_valid(&text),
                fits,
                "{} octets of {unit}",
                text.len()
            );
            assert_eq!(
                matches!(
                    wide.parse(&text),
                    Err(MailboxParserError::Constraint {
                        constraint: MailboxConstraint::MaxLength,
                        ..
                    })
                ),
                !fits
            );
        }
        // Three code points are fewer than 4, whatever their octets.
        assert!(matches!(
            wide.parse(&format!("a@{unit}")),
            Err(MailboxParserError::Constraint {
                constraint: MailboxConstraint::MinLength,
                ..
            })
        ));
        assert!(wide.is_valid(&format!("a@{unit}{unit}")));
    }
    // An ill-formed subpart is one: `a@` and `E2 82` are three code points, and fewer than 4.
    let two = [b'a', b'@', 0xE2, 0x82];
    assert!(matches!(
        wide.parse(&two[..]),
        Err(MailboxParserError::Constraint {
            constraint: MailboxConstraint::MinLength,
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
        Err(MailboxParserError::Constraint {
            constraint: MailboxConstraint::MinLength,
            ..
        })
    ));
    assert!(matches!(
        least.parse("a@@"),
        Err(MailboxParserError::Constraint {
            constraint: MailboxConstraint::MinLength,
            ..
        })
    ));
}

#[test]
fn punycode_is_held_to_256_code_points_read_and_written() {
    let text = |length: usize| "a".repeat(length - 1) + "-";
    // 256 code points of a text of ASCII: the 255 basic code points and a delimiter.
    assert_eq!(decode_punycode(&text(256)).unwrap(), "a".repeat(255));
    let refused = decode_punycode(&text(257)).unwrap_err();
    assert!(matches!(
        refused,
        PunycodeError::Limit {
            limit: PunycodeLimit::TooLong,
            bound: 256,
            index: Some(0),
            ..
        }
    ));
    // Judged before the text is decoded, in code points: 257 of two, three and four octets are
    // refused for their length alone, and 256 are not.
    for unit in ["\u{e9}", "\u{20ac}", "\u{1f600}"] {
        assert!(matches!(
            decode_punycode(&unit.repeat(257)).unwrap_err(),
            PunycodeError::Limit {
                limit: PunycodeLimit::TooLong,
                bound: 256,
                index: Some(0),
                ..
            }
        ));
        assert!(!matches!(
            decode_punycode(&unit.repeat(256)).unwrap_err(),
            PunycodeError::Limit {
                limit: PunycodeLimit::TooLong,
                bound: 256,
                ..
            }
        ));
    }
    // An ill-formed subpart is one code point: 256 of `E2 82` are 512 octets and not too long, and
    // 257 are.
    for bad in [&[0xE2u8, 0x82][..], &[0xF0, 0x9F, 0x98]] {
        assert!(!matches!(
            decode_punycode(&bad.repeat(256)).unwrap_err(),
            PunycodeError::Limit {
                limit: PunycodeLimit::TooLong,
                bound: 256,
                ..
            }
        ));
        assert!(matches!(
            decode_punycode(&bad.repeat(257)).unwrap_err(),
            PunycodeError::Limit {
                limit: PunycodeLimit::TooLong,
                bound: 256,
                ..
            }
        ));
    }
    // Written: 256 code points of ASCII make 256 and a delimiter, which is one over.
    assert_eq!(encode_punycode(&"a".repeat(255)).unwrap().len(), 256);
    let refused = encode_punycode(&"a".repeat(256)).unwrap_err();
    assert!(matches!(
        refused,
        PunycodeError::Limit {
            limit: PunycodeLimit::TooLong,
            bound: 256,
            index: None,
            ..
        }
    ));
    assert!(matches!(
        encode_punycode(&"\u{e9}".repeat(5000)).unwrap_err(),
        PunycodeError::Limit {
            limit: PunycodeLimit::TooLong,
            bound: 256,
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
        Err(HostNameParserError::Syntax {
            reason: HostNameReason::LabelTooLong,
            index: Some(0),
            ..
        })
    ));
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
    assert!(HostName::is_valid(&name(&[63, 63, 63, 61])));
    assert!(matches!(
        HostName::parse(&name(&[63, 63, 63, 62])),
        Err(HostNameParserError::Syntax {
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
            Err(HostNameParserError::Syntax {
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

/// A refusal of a length carries the figure the length was held to, the default where `max_length`
/// is not set, and every other refusal of an option carries none.
#[test]
fn a_refusal_of_a_length_carries_its_bound() {
    let iri = IriParser::IRI.parse(&"a".repeat(8193)).unwrap_err();
    assert!(matches!(
        iri,
        IriParserError::Constraint {
            constraint: IriConstraint::MaxLength,
            bound: Some(8192),
            ..
        }
    ));
    let short = IriParser::iri_builder()
        .min_length(40)
        .build()
        .unwrap()
        .parse("a:b")
        .unwrap_err();
    assert!(matches!(
        short,
        IriParserError::Constraint {
            constraint: IriConstraint::MinLength,
            bound: Some(40),
            ..
        }
    ));
    let schemes = IriParser::iri_builder()
        .schemes(&["https"])
        .build()
        .unwrap()
        .parse("ftp://a")
        .unwrap_err();
    assert!(matches!(
        schemes,
        IriParserError::Constraint {
            constraint: IriConstraint::Schemes,
            bound: None,
            ..
        }
    ));
    let template = UriTemplateParser::builder()
        .max_length(10)
        .build()
        .unwrap()
        .parse(&"a".repeat(11))
        .unwrap_err();
    assert!(matches!(
        template,
        UriTemplateParserError::Constraint {
            bound: Some(10),
            ..
        }
    ));
    let long = decode_punycode(&"a".repeat(257)).unwrap_err();
    assert!(matches!(
        long,
        PunycodeError::Limit {
            limit: PunycodeLimit::TooLong,
            bound: 256,
            index: Some(0),
            ..
        }
    ));
    assert_eq!(
        long.to_string(),
        "more than 256 code points of Punycode, at byte 0"
    );
}
