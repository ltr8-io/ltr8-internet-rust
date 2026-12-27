//! The rules of RFC 5892 and RFC 5893 that the suite's cases leave to the library, each held by a
//! text that only the rule refuses or admits, and the order of the names of a template.

use ltr8_internet::{
    HostNameFormat, HostNameParserError, HostNameReason, PunycodeError, PunycodeReason,
    UriTemplateFormat, decode_punycode,
};

fn refused(text: &str) -> HostNameReason {
    match HostNameFormat::STANDARD.read(text) {
        Err(HostNameParserError::Syntax { reason, .. }) => reason,
        other => panic!("{text:?} gave {other:?}"),
    }
}

#[test]
fn a_zwnj_follows_a_left_or_dual_joining_letter_and_precedes_a_right_or_dual_one() {
    // RFC 5892 appendix A.1 wants a Left_Joining or Dual_Joining letter before the ZWNJ and a
    // Right_Joining or Dual_Joining one after it: BEH is D, ALEF is R.
    assert!(
        HostNameFormat::STANDARD
            .read("\u{628}\u{200c}\u{627}")
            .is_ok()
    );
    // HAMZA joins to neither side, so the rule is not met.
    // U+A872 is Left_Joining and U+1820 Dual_Joining.
    assert!(
        HostNameFormat::STANDARD
            .read("\u{a872}\u{200c}\u{1820}")
            .is_ok()
    );
    // A transparent mark between the ZWNJ and the ALEF is skipped by the context.
    assert!(
        HostNameFormat::STANDARD
            .read("\u{628}\u{200c}\u{64b}\u{627}")
            .is_ok()
    );
    assert_eq!(
        refused("\u{628}\u{200c}\u{621}"),
        HostNameReason::CharacterNotPermitted
    );
}

#[test]
fn punycode_digits_that_pass_two_to_the_31st_overflow() {
    assert!(matches!(
        decode_punycode("99999999"),
        Err(PunycodeError::Syntax {
            reason: PunycodeReason::Overflow,
            index: Some(0),
            ..
        })
    ));
}

#[test]
fn a_left_to_right_label_in_a_bidi_name_ends_in_a_letter_or_a_number() {
    // RFC 5893 rule 6. The katakana middle dot is allowed after a katakana letter, and is neutral.
    assert!(HostNameFormat::STANDARD.read("\u{30a2}.\u{5d0}").is_ok());
    assert_eq!(
        refused("\u{30a2}\u{30fb}.\u{5d0}"),
        HostNameReason::BidiRule
    );
}

#[test]
fn an_arabic_number_has_no_place_in_a_left_to_right_label() {
    // RFC 5893 rule 5: ARABIC-INDIC DIGIT ONE is AN, which also makes the name a bidi name.
    assert_eq!(refused("a\u{661}b"), HostNameReason::BidiRule);
}

#[test]
fn the_names_of_a_template_are_in_the_order_of_their_first_use_however_many() {
    // 100 names of three letters, each used five times, the second to fifth uses in other orders.
    let names: Vec<String> = (0..100).map(|n| format!("n{n:02}")).collect();
    let mut text = String::new();
    for round in 0..5 {
        for k in 0..100 {
            let at = if round == 0 {
                k
            } else {
                (k * (2 * round + 1) + round) % 100
            };
            text.push_str(&format!("{{{}}}", names[at]));
        }
    }
    let template = UriTemplateFormat::STANDARD.read(&text).unwrap();
    let got: Vec<&str> = template.variables().collect();
    let want: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(got, want);
    // The same past 20 names, each used twice, the second use in reverse.
    let mut text = String::new();
    for name in &names[..40] {
        text.push_str(&format!("{{{name}}}"));
    }
    for name in names[..40].iter().rev() {
        text.push_str(&format!("{{{name}}}"));
    }
    let template = UriTemplateFormat::STANDARD.read(&text).unwrap();
    assert_eq!(template.variables().collect::<Vec<_>>(), &want[..40]);
}
