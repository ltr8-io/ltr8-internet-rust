//! The two questions about a label that RFC 5892 and RFC 5893 ask: the first character it may not
//! hold, and whether the Bidi rule applies to it and what it refuses. Each rule is held by a label
//! of its own, and a differential test holds the answers to what the read of a host name does.

use ltr8_internet::{
    HostName, HostNameFormat, HostNameParserError, HostNameReason, IdnaBidiRule, encode_punycode,
    idna_bidi_violation, idna_character_violation, idna_has_right_to_left,
};

/// The contextual rules apply per occurrence, as erratum 3312 of RFC 5892 has it.
#[test]
fn the_contextual_rules_apply_per_occurrence() {
    for (label, ok) in [
        ("l\u{b7}l", true),
        ("a\u{b7}l", false),
        ("l\u{b7}a", false),
        ("l\u{b7}l\u{b7}a", false),
        ("a\u{200c}", false),
        ("\u{915}\u{94d}\u{200c}", true),
        ("\u{915}\u{94d}\u{200d}", true),
        ("\u{200d}", false),
        ("\u{643}\u{200d}\u{643}", false),
        ("\u{628}\u{64b}\u{200d}\u{627}", false),
        ("\u{915}\u{200c}", false),
        ("\u{643}\u{200c}\u{643}", true),
        ("\u{643}\u{200c}", false),
        ("\u{643}\u{200c}\u{627}", true),
        ("\u{643}\u{200c}\u{627}a", true),
        ("\u{643}\u{200c}a", false),
        ("\u{5d0}\u{5f3}", true),
        ("\u{5f3}", false),
        ("\u{5d0}\u{5f4}", true),
        ("\u{3042}\u{30fb}", true),
        ("a\u{30fb}", false),
        ("\u{661}\u{660}", true),
        ("\u{661}\u{6f0}", false),
        ("\u{661}\u{660}\u{6f0}", false),
        ("\u{6f0}\u{660}", false),
        ("\u{375}\u{3b1}", true),
        ("\u{3b1}\u{375}", false),
        ("a\u{375}", false),
        ("\u{375}", false),
    ] {
        assert_eq!(
            idna_character_violation(label).is_none(),
            ok,
            "{label:?} is judged wrongly"
        );
    }
}

#[test]
fn a_contextual_rule_judges_the_character_before_or_after_as_rfc_5892_says() {
    // A.5 and A.6 want a Hebrew letter before; A.4 a Greek letter after.
    assert_eq!(idna_character_violation("\u{5d0}\u{5f3}"), None);
    assert_eq!(idna_character_violation("\u{5d0}\u{5f4}"), None);
    assert_eq!(idna_character_violation("\u{5f3}\u{5d0}"), Some(0));
    assert_eq!(idna_character_violation("\u{5f4}\u{5d0}"), Some(0));
    assert_eq!(idna_character_violation("a\u{5f3}"), Some(1));
    assert_eq!(idna_character_violation("\u{375}\u{3b1}"), None);
    assert_eq!(idna_character_violation("\u{3b1}\u{375}"), Some(2));
    assert_eq!(idna_character_violation("\u{375}"), Some(0));
    // A.2 gives a ZWJ the virama condition alone, so the joining types do not admit it.
    assert_eq!(idna_character_violation("\u{643}\u{200d}\u{643}"), Some(2));
    // A.3 wants an l on each side.
    assert_eq!(idna_character_violation("l\u{b7}l"), None);
}

#[test]
fn the_place_is_a_byte_and_the_first_character_refused() {
    assert_eq!(idna_character_violation(""), None);
    assert_eq!(idna_character_violation("abc"), None);
    assert_eq!(idna_character_violation("A"), Some(0));
    assert_eq!(idna_character_violation("a\u{200c}"), Some(1));
    assert_eq!(idna_character_violation("\u{627}\u{200c}"), Some(2));
    // Two characters are refused, and the first is the one named.
    assert_eq!(idna_character_violation("\u{e9}Ab-C"), Some(2));
    // A character of two bytes before it moves the place by two.
    assert_eq!(idna_character_violation("\u{e9}\u{e9}A"), Some(4));
    // An A-label is the ASCII it is.
    assert_eq!(idna_character_violation("xn--bcher-kva"), None);
    assert_eq!(idna_character_violation("xn--Bcher-kva"), Some(4));
}

#[test]
fn an_octet_of_no_character_is_one_that_no_label_holds() {
    assert_eq!(idna_character_violation(&[b'a', 0xFF]), Some(1));
    assert_eq!(idna_character_violation(&[0xC3]), Some(0));
    // A maximal subpart is one character: three bytes of a four-byte sequence, then a letter.
    assert_eq!(
        idna_character_violation(&[b'a', 0xF0, 0x9F, 0x98, b'b']),
        Some(1)
    );
    assert_eq!(idna_character_violation(&[0xC3, 0xA9, 0x80]), Some(2));
    // A lone octet has no class, and a bidi rule admits none.
    assert!(!idna_has_right_to_left(&[0xFF]));
    assert_eq!(idna_bidi_violation(&[0xFF]), Some(IdnaBidiRule::Rule1));
    assert_eq!(
        idna_bidi_violation(&[b'a', 0xFF]),
        Some(IdnaBidiRule::Rule5)
    );
    assert_eq!(
        idna_bidi_violation(&[0xD7, 0x90, 0xFF]),
        Some(IdnaBidiRule::Rule2)
    );
}

#[test]
fn a_label_is_a_str_or_octets() {
    assert_eq!(
        idna_character_violation(String::from("A").as_bytes()),
        Some(0)
    );
    assert_eq!(idna_character_violation(&String::from("A")), Some(0));
    assert_eq!(idna_character_violation(&b"A".to_vec()), Some(0));
    assert!(idna_has_right_to_left(&"\u{5d0}".as_bytes().to_vec()));
}

/// Each of RFC 5893 section 2's six conditions is broken, and held, by a label of its own.
#[test]
fn each_bidi_rule() {
    use IdnaBidiRule::{Rule1, Rule2, Rule3, Rule4, Rule5, Rule6};
    for (label, want) in [
        ("1\u{5d0}", Some(Rule1)),
        ("-a", Some(Rule1)),
        ("\u{661}", Some(Rule1)),
        ("", Some(Rule1)),
        ("\u{5d0}a", Some(Rule2)),
        ("\u{5d0}\u{628}a", Some(Rule2)),
        ("\u{5d0} ", Some(Rule2)),
        ("\u{5d0}-", Some(Rule3)),
        ("\u{5d0},", Some(Rule3)),
        ("\u{5d0}\u{301}\u{301}", None),
        ("\u{5d0}-\u{301}", Some(Rule3)),
        ("\u{5d0}1", None),
        ("\u{5d0}\u{661}", None),
        ("\u{5d0}1\u{661}", Some(Rule4)),
        ("\u{628}\u{661}1", Some(Rule4)),
        ("a\u{5d0}", Some(Rule5)),
        ("a\u{661}", Some(Rule5)),
        ("a\u{628}", Some(Rule5)),
        ("a-", Some(Rule6)),
        ("a,", Some(Rule6)),
        ("a1", None),
        ("a-1", None),
        ("a", None),
        ("a\u{301}", None),
        ("abc", None),
    ] {
        assert_eq!(idna_bidi_violation(label), want, "{label:?}");
    }
}

#[test]
fn a_rule_has_a_number_and_a_name() {
    for (at, rule) in IdnaBidiRule::ALL.iter().enumerate() {
        assert_eq!(usize::from(rule.number()), at + 1);
        assert_eq!(rule.name(), format!("BIDI_RULE_{}", at + 1));
    }
    assert_eq!(IdnaBidiRule::ALL.len(), 6);
}

#[test]
fn the_rule_applies_where_a_character_is_right_to_left() {
    assert!(idna_has_right_to_left("\u{5d0}"));
    assert!(idna_has_right_to_left("\u{628}"));
    assert!(idna_has_right_to_left("\u{661}"));
    assert!(idna_has_right_to_left("a\u{5d0}"));
    assert!(!idna_has_right_to_left("abc"));
    assert!(!idna_has_right_to_left("abc1"));
    assert!(!idna_has_right_to_left(""));
    assert!(!idna_has_right_to_left("\u{3042}"));
}

#[test]
fn a_bidi_answer_holds_with_or_without_the_rule_applying() {
    // The rule is judged whether or not it applies: a caller asks the first question first.
    assert!(!idna_has_right_to_left("1abc"));
    assert_eq!(idna_bidi_violation("1abc"), Some(IdnaBidiRule::Rule1));
    assert!(HostNameFormat::STANDARD.read("1abc.example").is_ok());
}

// The differential test: a deterministic generator, and no dependency.

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Characters that each rule of the two questions turns on, with ASCII beside them.
const POOL: &[u32] = &[
    0x61, 0x62, 0x6C, 0x31, 0x2D, 0x2C, 0x20, 0xE9, 0xFC, 0xB7, 0x200C, 0x200D, 0x375, 0x3B1,
    0x5D0, 0x5D1, 0x5F3, 0x5F4, 0x301, 0x64B, 0x627, 0x628, 0x621, 0x643, 0x660, 0x661, 0x6F0,
    0x6F1, 0x915, 0x94D, 0x937, 0x3042, 0x30A2, 0x30FB, 0x4E00, 0x1820, 0xA872, 0x2D,
];

fn random_char(r: &mut Random) -> char {
    let c = if r.below(4) == 0 {
        // Any code point at all, from the planes the standard defines or leaves unassigned.
        let plane = [0, 0, 0, 1, 2, 3, 14][r.below(7)];
        (plane << 16) + (r.next() % 0x1_0000) as u32
    } else {
        POOL[r.below(POOL.len())]
    };
    // The read folds ASCII to lower case before it judges a label, and the questions do not.
    char::from_u32(c).unwrap_or('\u{fffd}').to_ascii_lowercase()
}

fn random_label(r: &mut Random) -> String {
    let length = 1 + r.below(6);
    let mut label: String = (0..length).map(|_| random_char(r)).collect();
    // A label of a name has no dot and no percent sign, which the read judges first.
    label.retain(|c| c != '.' && c != '%');
    label
}

fn reason_of(result: Result<HostName, HostNameParserError>) -> Option<(HostNameReason, usize)> {
    match result {
        Ok(_) => None,
        Err(HostNameParserError::Syntax { reason, index, .. }) => {
            Some((reason, index.unwrap_or(0)))
        }
        Err(other) => panic!("{other:?}"),
    }
}

/// Reasons that the read gives before it judges a character, or for a label of ASCII alone, which
/// it reads by RFC 1123's letters, digits and hyphens, and that these answers have no part in.
fn is_layout(reason: HostNameReason) -> bool {
    use HostNameReason::{
        Empty, LabelCharacter, LabelHyphen, LabelTooLong, LeadingCombiningMark, NotAnALabel,
        NotNfc, ReservedHyphens,
    };
    matches!(
        reason,
        Empty
            | LabelCharacter
            | LabelHyphen
            | LabelTooLong
            | LeadingCombiningMark
            | NotAnALabel
            | NotNfc
            | ReservedHyphens
    )
}

/// What the read of the name must say about the label, by what the two questions say of it.
fn check_label(label: &[u8], forms: &[Vec<u8>]) -> Vec<Option<HostNameReason>> {
    let character = idna_character_violation(label);
    let applies = idna_has_right_to_left(label);
    let bidi = idna_bidi_violation(label);
    let mut kinds = Vec::new();
    for form in forms {
        let read = reason_of(HostNameFormat::STANDARD.read(form));
        kinds.push(read.map(|(reason, _)| reason));
        match read {
            Some((reason, _)) if is_layout(reason) => {}
            Some((HostNameReason::CharacterNotPermitted, at)) => {
                // The read counts from the start of the text, and the label starts it.
                // The read of an A-label names the label's start, as it names the start of a
                // label it refuses for a reason of the whole.
                let want = if form.starts_with(b"xn--") {
                    Some(0)
                } else {
                    character
                };
                assert_eq!(want, Some(at), "{label:?} in {form:?}");
                assert!(character.is_some(), "{label:?} in {form:?}");
            }
            Some((HostNameReason::LastLabelDigit, _)) => {
                assert_eq!(character, None, "{label:?} in {form:?}");
            }
            other => {
                assert_eq!(character, None, "{label:?} in {form:?} read {other:?}");
                let refuses = applies && bidi.is_some();
                assert_eq!(
                    other.is_some_and(|(r, _)| r == HostNameReason::BidiRule),
                    refuses,
                    "{label:?} in {form:?} read {other:?}"
                );
            }
        }
    }
    kinds
}

#[test]
fn the_questions_agree_with_the_read_of_a_host_name() {
    let mut r = Random(0x9E37_79B9_7F4A_7C15);
    let (mut not_permitted, mut bidi, mut read) = (0, 0, 0);
    for _ in 0..60_000 {
        let label = random_label(&mut r);
        if label.is_empty() {
            continue;
        }
        let mut forms = vec![label.clone().into_bytes()];
        if let Ok(digits) = encode_punycode(&label) {
            // The read of a label's A-label judges the label it decodes to the same way.
            if !label.is_ascii() {
                forms.push(format!("xn--{digits}").into_bytes());
            }
        }
        for kind in check_label(label.as_bytes(), &forms) {
            match kind {
                Some(HostNameReason::CharacterNotPermitted) => not_permitted += 1,
                Some(HostNameReason::BidiRule) => bidi += 1,
                None => read += 1,
                Some(_) => {}
            }
        }
    }
    // The test judges each kind of answer, and not only the one that is easy to get.
    assert!(not_permitted > 3_000 && bidi > 300 && read > 3_000);
}

#[test]
fn the_questions_agree_with_the_read_of_a_name_of_two_labels() {
    let mut r = Random(0x2545_F491_4F6C_DD1D);
    for _ in 0..40_000 {
        let (a, b) = (random_label(&mut r), random_label(&mut r));
        if a.is_empty() || b.is_empty() {
            continue;
        }
        let name = format!("{a}.{b}");
        let read = reason_of(HostNameFormat::STANDARD.read(&name));
        if read.is_some_and(|(reason, _)| {
            is_layout(reason) || reason == HostNameReason::LastLabelDigit
        }) {
            continue;
        }
        if let Some((HostNameReason::CharacterNotPermitted, at)) = read {
            let (in_a, in_b) = (idna_character_violation(&a), idna_character_violation(&b));
            let want = in_a.or_else(|| in_b.map(|c| c + a.len() + 1));
            assert_eq!(want, Some(at), "{name:?}");
            continue;
        }
        assert_eq!(idna_character_violation(&a), None, "{name:?} read {read:?}");
        assert_eq!(idna_character_violation(&b), None, "{name:?}");
        let applies = idna_has_right_to_left(&a) || idna_has_right_to_left(&b);
        let breaks = idna_bidi_violation(&a).is_some() || idna_bidi_violation(&b).is_some();
        assert_eq!(
            read.is_some_and(|(r, _)| r == HostNameReason::BidiRule),
            applies && breaks,
            "{name:?} read {read:?}"
        );
    }
}

#[test]
fn the_questions_agree_with_the_read_of_octets_that_are_no_utf_8() {
    let mut r = Random(0xD1B5_4A32_D192_ED03);
    let mut refused = 0;
    for _ in 0..40_000 {
        let length = 1 + r.below(5);
        let label: Vec<u8> = (0..length)
            .map(|_| match r.below(3) {
                0 => 0x80 + (r.next() % 0x80) as u8,
                1 => b"ab-1"[r.below(4)],
                _ => 0xC0 + (r.next() % 0x40) as u8,
            })
            .collect();
        check_label(&label, std::slice::from_ref(&label));
        if matches!(
            reason_of(HostNameFormat::STANDARD.read(&label)),
            Some((HostNameReason::CharacterNotPermitted, _))
        ) {
            refused += 1;
        }
    }
    assert!(refused > 1_000, "only {refused} of the labels were refused");
}
