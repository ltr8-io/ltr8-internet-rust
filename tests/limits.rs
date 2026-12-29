//! The length of a text: the default of each type that has a variable length, the upper bound that
//! a caller may raise it to, and what a limit is made of.

use ltr8_internet::{
    HostNameFormat, HostNameParserError, HostNameReason, IriConstraint, IriFormat, IriGrammar,
    IriParserError, MailboxConstraint, MailboxFormat, MailboxParserError, PunycodeError,
    PunycodeLimit, UriTemplateConstraint, UriTemplateFormat, UriTemplateParserError,
    decode_punycode, encode_punycode,
};

/// A reference of exactly this many octets, which is a path of one letter.
fn reference(length: usize) -> String {
    format!("s:/{}", "a".repeat(length - 3))
}

#[test]
fn a_reference_is_read_to_8192_code_points_and_to_65536_where_a_caller_raises_it() {
    for format in [IriFormat::new(IriGrammar::Uri), IriFormat::STANDARD] {
        assert!(format.read(&reference(8192)).is_ok());
        assert!(matches!(
            format.read(&reference(8193)),
            Err(IriParserError::Length {
                constraint: IriConstraint::MaxLength,
                ..
            })
        ));
    }
    let raised = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .max_length(65536)
        .build()
        .unwrap();
    assert!(raised.is_valid(&reference(65536)));
    assert!(!raised.is_valid(&reference(65537)));
    assert!(
        IriFormat::builder()
            .grammar(IriGrammar::Uri)
            .max_length(65537)
            .build()
            .is_err()
    );
    assert!(IriFormat::builder().max_length(u64::MAX).build().is_err());
    // A length is of the text as written, in code points: at 8,192, one under and one over, with
    // characters of two, three and four octets.
    for unit in ["\u{e9}", "\u{20ac}", "\u{1f600}"] {
        for (count, fits) in [(8191, true), (8192, true), (8193, false)] {
            let text = format!("s:/{}", unit.repeat(count - 3));
            assert_eq!(
                IriFormat::STANDARD.is_valid(&text),
                fits,
                "{} octets of {unit}",
                text.len()
            );
            let verdict = IriFormat::STANDARD.read(&text);
            assert_eq!(
                matches!(
                    verdict,
                    Err(IriParserError::Length {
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
        let at = IriFormat::STANDARD.read(&ill_formed(bad, 8192));
        assert!(
            !matches!(
                at,
                Err(IriParserError::Length {
                    constraint: IriConstraint::MaxLength,
                    ..
                })
            ),
            "{bad:02x?} at 8192"
        );
        assert!(matches!(
            IriFormat::STANDARD.read(&ill_formed(bad, 8193)),
            Err(IriParserError::Length {
                constraint: IriConstraint::MaxLength,
                ..
            })
        ));
    }
    // The least is of code points too: three of two octets are not shorter than 3.
    let least = IriFormat::builder().min_length(3).build().unwrap();
    assert!(least.is_valid("\u{e9}\u{e9}\u{e9}"));
    assert!(!least.is_valid("\u{e9}\u{e9}"));
    assert!(matches!(
        least.read(&[0xE2u8, 0x82][..]),
        Err(IriParserError::Length {
            constraint: IriConstraint::MinLength,
            ..
        })
    ));
    // A `%C3%A9` is six.
    let encoded = format!("s:/{}", "%C3%A9".repeat(1364));
    assert_eq!(encoded.len(), 3 + 8184);
    assert!(IriFormat::new(IriGrammar::Uri).is_valid(&encoded));
    assert!(!IriFormat::new(IriGrammar::Uri).is_valid(&format!("{encoded}%C3%A9")));
    // The empty text is a reference, and so a maximum of 0 admits it and nothing else.
    let none = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .max_length(0)
        .build()
        .unwrap();
    assert!(none.is_valid(""));
    assert!(!none.is_valid("a"));
    // A least length refuses a short text, and the least above the greatest makes no format.
    let least = IriFormat::builder()
        .grammar(IriGrammar::Uri)
        .min_length(5)
        .build()
        .unwrap();
    assert!(!least.is_valid("a:b"));
    assert!(least.is_valid("a:bcd"));
    assert!(
        IriFormat::builder()
            .grammar(IriGrammar::Uri)
            .min_length(8193)
            .build()
            .is_err()
    );
    assert!(
        IriFormat::builder()
            .grammar(IriGrammar::Uri)
            .min_length(10)
            .max_length(9)
            .build()
            .is_err()
    );
    assert!(
        IriFormat::builder()
            .grammar(IriGrammar::Uri)
            .min_length(9)
            .max_length(9)
            .build()
            .is_ok()
    );
}

#[test]
fn a_template_is_read_to_8192_code_points_and_to_65536_where_a_caller_raises_it() {
    let template = |length: usize| format!("{{a}}{}", "b".repeat(length - 3));
    assert!(UriTemplateFormat::STANDARD.read(&template(8192)).is_ok());
    assert!(matches!(
        UriTemplateFormat::STANDARD.read(&template(8193)),
        Err(UriTemplateParserError::Length {
            constraint: UriTemplateConstraint::MaxLength,
            ..
        })
    ));
    let raised = UriTemplateFormat::builder()
        .max_length(65536)
        .build()
        .unwrap();
    assert!(raised.is_valid(&template(65536)));
    assert!(!raised.is_valid(&template(65537)));
    assert!(
        UriTemplateFormat::builder()
            .max_length(65537)
            .build()
            .is_err()
    );
    let none = UriTemplateFormat::builder().max_length(0).build().unwrap();
    assert!(none.is_valid("") && !none.is_valid("a"));
    assert!(
        UriTemplateFormat::builder()
            .min_length(8193)
            .build()
            .is_err()
    );
    // A length is of code points: 65,536 of four octets are 262,144 octets, and a name starts
    // beyond 16 bits of them.
    let wide = |count: usize| format!("{}{{a}}", "\u{1f600}".repeat(count - 3));
    let parsed = raised.read(&wide(65536)).unwrap();
    assert_eq!(parsed.variables().collect::<Vec<_>>(), ["a"]);
    assert!(!raised.is_valid(&wide(65537)));
    assert!(UriTemplateFormat::STANDARD.read(&wide(8192)).is_ok());
    assert!(matches!(
        UriTemplateFormat::STANDARD.read(&wide(8193)),
        Err(UriTemplateParserError::Length {
            constraint: UriTemplateConstraint::MaxLength,
            ..
        })
    ));
    // Names are at most as many as the text: 65536 octets of one letter names, which is
    // `{a,a,a,...}`.
    let many = format!("{{{}}}", ["a"; 32767].join(","));
    assert_eq!(many.len(), 65535);
    let parsed = raised.read(&many).unwrap();
    assert_eq!(parsed.variables().collect::<Vec<_>>(), ["a"]);
    let last = format!("{{{}b}}", "a,".repeat(32766));
    let parsed = raised.read(&last).unwrap();
    assert_eq!(parsed.variables().count(), 2);
    assert_eq!(parsed.variables().last(), Some("b"));
}

#[test]
fn a_mailbox_of_any_dot_atom_domain_is_read_to_1024_code_points_and_to_8192_raised() {
    let any = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .build()
        .unwrap();
    let mailbox = |length: usize| format!("a@{}", "b".repeat(length - 2));
    assert!(any.is_valid(&mailbox(1024)));
    assert!(matches!(
        any.read(&mailbox(1025)),
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MaxLength,
            ..
        })
    ));
    let raised = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .max_length(8192)
        .build()
        .unwrap();
    assert!(raised.is_valid(&mailbox(8192)));
    assert!(!raised.is_valid(&mailbox(8193)));
    assert!(
        MailboxFormat::builder()
            .allow_dot_atom_domain(true)
            .max_length(8193)
            .build()
            .is_err()
    );
    assert!(
        MailboxFormat::builder()
            .allow_dot_atom_domain(true)
            .max_length(0)
            .build()
            .is_err()
    );
    assert!(
        MailboxFormat::builder()
            .allow_dot_atom_domain(true)
            .max_length(1)
            .build()
            .is_ok()
    );
    // A length without the option that reads by it makes no format, and the standard's own limits
    // bound a mailbox otherwise: 64 octets of local part, and a host name.
    assert!(MailboxFormat::builder().max_length(10).build().is_err());
    assert!(MailboxFormat::builder().min_length(1).build().is_err());
    assert!(MailboxFormat::builder().min_length(0).build().is_err());
    assert!(
        MailboxFormat::builder()
            .allow_dot_atom_domain(false)
            .max_length(10)
            .build()
            .is_err()
    );
    assert!(MailboxFormat::STANDARD.is_valid(&format!("{}@example.com", "a".repeat(64))));
    assert!(!MailboxFormat::STANDARD.is_valid(&format!("{}@example.com", "a".repeat(65))));
    let long_local = MailboxFormat::STANDARD.read(&format!("{}@example.com", "a".repeat(65)));
    assert!(matches!(
        long_local,
        Err(MailboxParserError::Syntax { index: None, .. })
    ));
    // The length is judged first, whatever else is wrong.
    assert!(matches!(
        any.read(&format!("@@@{}", "\u{0}".repeat(2000))),
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MaxLength,
            ..
        })
    ));
    // The length is of code points: at 1,024, one under and one over, with characters of two,
    // three and four octets, and a minimum that counts the same.
    let wide = MailboxFormat::builder()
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
                    wide.read(&text),
                    Err(MailboxParserError::Length {
                        constraint: MailboxConstraint::MaxLength,
                        ..
                    })
                ),
                !fits
            );
        }
        // Three code points are fewer than 4, whatever their octets.
        assert!(matches!(
            wide.read(&format!("a@{unit}")),
            Err(MailboxParserError::Length {
                constraint: MailboxConstraint::MinLength,
                ..
            })
        ));
        assert!(wide.is_valid(&format!("a@{unit}{unit}")));
    }
    // An ill-formed subpart is one: `a@` and `E2 82` are three code points, and fewer than 4.
    let two = [b'a', b'@', 0xE2, 0x82];
    assert!(matches!(
        wide.read(&two[..]),
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MinLength,
            ..
        })
    ));
    let least = MailboxFormat::builder()
        .allow_dot_atom_domain(true)
        .min_length(8)
        .build()
        .unwrap();
    assert!(matches!(
        least.read("a@b"),
        Err(MailboxParserError::Length {
            constraint: MailboxConstraint::MinLength,
            ..
        })
    ));
    assert!(matches!(
        least.read("a@@"),
        Err(MailboxParserError::Length {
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
    assert!(HostNameFormat::STANDARD.is_valid(&name(&[63])));
    assert!(matches!(
        HostNameFormat::STANDARD.read(&name(&[64])),
        Err(HostNameParserError::Syntax {
            reason: HostNameReason::LabelTooLong,
            index: Some(0),
            ..
        })
    ));
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
    assert!(HostNameFormat::STANDARD.is_valid(&name(&[63, 63, 63, 61])));
    assert!(matches!(
        HostNameFormat::STANDARD.read(&name(&[63, 63, 63, 62])),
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
        match HostNameFormat::STANDARD.read(&name) {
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
    let parsed = HostNameFormat::STANDARD.read(&name).unwrap();
    assert!(parsed.ascii().len() > 253 - 56 && parsed.ascii().len() <= 253);
    assert!(
        parsed.unicode().len() > 253,
        "the name is longer as U-labels"
    );
}

/// A refusal of a length carries the text's count of code points and the figure the length was
/// held to, the default where `max_length` is not set, and a refusal of another option where the
/// scheme ends.
#[test]
fn a_refusal_of_a_length_carries_its_bound() {
    let iri = IriFormat::STANDARD.read(&"a".repeat(8193)).unwrap_err();
    assert_eq!(
        iri,
        IriFormat::STANDARD.read(&"a".repeat(8193)).unwrap_err()
    );
    assert!(matches!(
        iri,
        IriParserError::Length {
            constraint: IriConstraint::MaxLength,
            count: 8193,
            bound: 8192,
            ..
        }
    ));
    let short = IriFormat::builder()
        .min_length(40)
        .build()
        .unwrap()
        .read("a:b")
        .unwrap_err();
    assert!(matches!(
        short,
        IriParserError::Length {
            constraint: IriConstraint::MinLength,
            count: 3,
            bound: 40,
            ..
        }
    ));
    let schemes = IriFormat::builder()
        .schemes(&["https"])
        .build()
        .unwrap()
        .read("ftp://a")
        .unwrap_err();
    assert!(matches!(
        schemes,
        IriParserError::Constraint {
            constraint: IriConstraint::Schemes,
            scheme_end: Some(3),
            ..
        }
    ));
    let template = UriTemplateFormat::builder()
        .max_length(10)
        .build()
        .unwrap()
        .read(&"a".repeat(11))
        .unwrap_err();
    assert!(matches!(
        template,
        UriTemplateParserError::Length {
            constraint: UriTemplateConstraint::MaxLength,
            count: 11,
            bound: 10,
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

/// The hub's cases added at version 3 of `host-name-idna.json` and `punycode.json` that a Rust
/// `str` holds: the contexts of U+00B7, U+200C, U+200D, U+0375 and U+30FB, the Bidi rule of a
/// label of a letter of no direction, an A-label whose Punycode overflows, and the Punycode of two
/// characters whose deltas damp. The hub counts an index in code points and this port in bytes, so
/// each index is the hub's figure, turned to the byte that code point starts at.
#[test]
fn the_cases_the_hub_added_to_names_and_punycode_are_answered() {
    let at = |text: &str, code_points: usize| {
        text.char_indices()
            .nth(code_points)
            .map_or(text.len(), |(index, _)| index)
    };
    for (id, text, refused) in [
        (
            "host-name-idna.name.92",
            "\u{5d0}a\u{5d0}.example",
            Some(("BIDI_RULE", 0)),
        ),
        (
            "host-name-idna.name.93",
            "\u{5d0}\u{2b9}.example",
            Some(("BIDI_RULE", 0)),
        ),
        (
            "host-name-idna.u00b7.4",
            "l\u{b7}.example",
            Some(("CHARACTER_NOT_PERMITTED", 1)),
        ),
        (
            "host-name-idna.u00b7.5",
            "example.l\u{b7}",
            Some(("CHARACTER_NOT_PERMITTED", 9)),
        ),
        (
            "host-name-idna.context-j-right.7",
            "\u{628}\u{200d}\u{628}.example",
            Some(("CHARACTER_NOT_PERMITTED", 1)),
        ),
        (
            "host-name-idna.context-j-right.8",
            "\u{a872}\u{200c}\u{a872}.example",
            Some(("CHARACTER_NOT_PERMITTED", 1)),
        ),
        (
            "host-name-idna.context-properties.1",
            "\u{3007}\u{30fb}.example",
            None,
        ),
        (
            "host-name-idna.context-properties.2",
            "\u{309d}\u{30fb}.example",
            None,
        ),
        (
            "host-name-idna.context-properties.3",
            "\u{30fd}\u{30fb}.example",
            None,
        ),
        (
            "host-name-idna.context-properties.4",
            "\u{30fb}\u{3400}.example",
            None,
        ),
        (
            "host-name-idna.context-properties.5",
            "\u{375}\u{1d26}.example",
            None,
        ),
        (
            "host-name-idna.context-properties.6",
            "\u{375}\u{375}.example",
            Some(("CHARACTER_NOT_PERMITTED", 1)),
        ),
        (
            "host-name-idna.context-properties.7",
            "\u{647}\u{200c}\u{627}.example",
            None,
        ),
        (
            "host-name-idna.context-properties.8",
            "\u{30fb}\u{30fb}2\u{0}\u{3007}=1z.example",
            Some(("CHARACTER_NOT_PERMITTED", 3)),
        ),
        (
            "host-name-idna.a-label-overflow.1",
            "xn--99999999999999999999999999a.example",
            Some(("NOT_AN_A_LABEL", 0)),
        ),
        (
            "host-name-idna.a-label-overflow.2",
            "a.xn--a-99999999999999999999999999a",
            Some(("NOT_AN_A_LABEL", 2)),
        ),
    ] {
        let read = HostNameFormat::STANDARD.read(text);
        match refused {
            None => {
                let mut written = String::new();
                HostNameFormat::STANDARD
                    .write(&mut written, &read.unwrap())
                    .unwrap();
                assert_eq!(written, text, "{id}");
            }
            Some((reason, index)) => {
                let Err(HostNameParserError::Syntax {
                    reason: said,
                    index: place,
                    ..
                }) = read
                else {
                    panic!("{id}: {read:?}");
                };
                assert_eq!(
                    (said.code(), place),
                    (reason, Some(at(text, index))),
                    "{id}"
                );
            }
        }
    }
    for (id, text, reason) in [
        (
            "punycode.text.43",
            "99999999999999999999999999a",
            "OVERFLOW",
        ),
        ("punycode.text.44", "\u{80}-a", "NOT_BASIC"),
    ] {
        let Err(PunycodeError::Syntax {
            reason: said,
            index,
            ..
        }) = decode_punycode(text)
        else {
            panic!("{id}");
        };
        assert_eq!((said.code(), index), (reason, Some(0)), "{id}");
    }
    for (id, text, written) in [
        ("punycode.value.12", "\u{4a61}\u{a163}", "npp243s"),
        ("punycode.value.13", "\u{9a78}\u{526d}", "ier496o"),
    ] {
        assert_eq!(encode_punycode(text).as_deref(), Ok(written), "{id}");
        assert_eq!(decode_punycode(written).as_deref(), Ok(text), "{id}");
    }
    // punycode.value.17: 257 code points are past the limit before any is encoded.
    assert!(matches!(
        encode_punycode(&"a".repeat(257)),
        Err(PunycodeError::Limit {
            limit: PunycodeLimit::TooLong,
            bound: 256,
            index: None,
            ..
        })
    ));
}
