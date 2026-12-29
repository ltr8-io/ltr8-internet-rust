//! IDNA2008's character rules for a label: RFC 5892's derived property and its contextual rules
//! (Appendix A), and RFC 5893 section 2's Bidi rule. Every property of Unicode that they read is
//! ltr8-unicode-identifier's, at the version that library has. What RFC 5892 fixes itself, its
//! exceptions, its blocks and the conjoining jamo, is here.

use ltr8_unicode_identifier::{
    BidiClass, GeneralCategory, JoiningType, Normalization, Script, Unicode, bidi_class,
    general_category, is_default_ignorable, is_virama, is_whitespace, joining_type,
};

use alloc::vec::Vec;

use crate::error::code_enum;
use crate::text::{Chars, to_char};

code_enum! {
    /// RFC 5892's derived property of a code point.
    IdnaProperty, name, "property" {
        /// Permitted in a label.
        PValid = "PVALID" => "permitted in a label",
        /// Permitted where RFC 5892 Appendix A's rule for a joiner holds.
        ContextJ = "CONTEXTJ" => "permitted where the rule for a joiner holds",
        /// Permitted where RFC 5892 Appendix A's rule for the character holds.
        ContextO = "CONTEXTO" => "permitted where the rule for the character holds",
        /// Not permitted.
        Disallowed = "DISALLOWED" => "not permitted in a label",
        /// Not assigned, in the version of Unicode the library has.
        Unassigned = "UNASSIGNED" => "not assigned in the version of Unicode that is used",
    }
}

code_enum! {
    /// The condition of RFC 5893 section 2's Bidi rule that a label breaks, the first of the six in
    /// the order the RFC gives them. Its names, `BIDI_RULE_1` to `BIDI_RULE_6`, are those the hub's
    /// `docs/surface.md` gives the six, and the hub's suite names none.
    IdnaBidiRule, name, "rule" {
        /// Condition 1: the first character is not `L`, `R` or `AL`, or the label is empty.
        Rule1 = "BIDI_RULE_1" => "the first character is not left-to-right or right-to-left",
        /// Condition 2: a right-to-left label holds a character of a class it may not.
        Rule2 = "BIDI_RULE_2" => "a right-to-left label holds a character of a class it may not",
        /// Condition 3: a right-to-left label does not end in `R`, `AL`, `EN` or `AN`.
        Rule3 = "BIDI_RULE_3" => "a right-to-left label does not end in a letter or a number",
        /// Condition 4: a right-to-left label holds both `EN` and `AN`.
        Rule4 = "BIDI_RULE_4" => "a right-to-left label holds both kinds of number",
        /// Condition 5: a left-to-right label holds a character of a class it may not.
        Rule5 = "BIDI_RULE_5" => "a left-to-right label holds a character of a class it may not",
        /// Condition 6: a left-to-right label does not end in `L` or `EN`.
        Rule6 = "BIDI_RULE_6" => "a left-to-right label does not end in a letter or a number",
    }
}

impl IdnaBidiRule {
    /// The number of the condition in RFC 5893 section 2, 1 to 6.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Rule1 => 1,
            Self::Rule2 => 2,
            Self::Rule3 => 3,
            Self::Rule4 => 4,
            Self::Rule5 => 5,
            Self::Rule6 => 6,
        }
    }
}

/// RFC 5892 section 2.6, the exceptions that are `PVALID`.
const EXCEPTION_PVALID: [u32; 6] = [0x00DF, 0x03C2, 0x06FD, 0x06FE, 0x0F0B, 0x3007];
/// Section 2.6, the exceptions that are `CONTEXTO`.
const EXCEPTION_CONTEXTO: [u32; 5] = [0x00B7, 0x0375, 0x05F3, 0x05F4, 0x30FB];
/// Section 2.6, the exceptions that are `DISALLOWED`, and U+3031 to U+3035 beside them.
const EXCEPTION_DISALLOWED: [u32; 5] = [0x0640, 0x07FA, 0x302E, 0x302F, 0x303B];
/// Section 2.4, `IgnorableBlocks`, and section 2.9, the conjoining jamo that Hangul_Syllable_Type
/// gives L, V or T.
const BLOCKED: [(u32, u32); 7] = [
    (0x20D0, 0x20FF),
    (0x1D100, 0x1D1FF),
    (0x1D200, 0x1D24F),
    (0x1100, 0x11FF),
    (0xA960, 0xA97C),
    (0xD7B0, 0xD7C6),
    (0xD7CB, 0xD7FB),
];

/// Whether the code point is one that Unicode gives no character, forever.
const fn is_noncharacter(c: u32) -> bool {
    (0xFDD0 <= c && c <= 0xFDEF) || (c & 0xFFFE) == 0xFFFE
}

fn is_ldh(c: u32) -> bool {
    matches!(c, 0x61..=0x7A | 0x30..=0x39 | 0x2D)
}

/// RFC 5892 section 3's algorithm, its steps in its order. A value that is no character is a
/// surrogate or an octet of no character, which is `DISALLOWED`.
pub(crate) fn property(c: u32) -> IdnaProperty {
    if EXCEPTION_PVALID.contains(&c) {
        return IdnaProperty::PValid;
    }
    if EXCEPTION_CONTEXTO.contains(&c)
        || (0x0660..=0x0669).contains(&c)
        || (0x06F0..=0x06F9).contains(&c)
    {
        return IdnaProperty::ContextO;
    }
    if EXCEPTION_DISALLOWED.contains(&c) || (0x3031..=0x3035).contains(&c) {
        return IdnaProperty::Disallowed;
    }
    let Some(ch) = to_char(c) else {
        return IdnaProperty::Disallowed;
    };
    let category = general_category(ch);
    if category == GeneralCategory::Unassigned && !is_noncharacter(c) {
        return IdnaProperty::Unassigned;
    }
    if is_ldh(c) {
        return IdnaProperty::PValid;
    }
    if c == 0x200C || c == 0x200D {
        return IdnaProperty::ContextJ;
    }
    // `Unstable`: NFKC of the case fold of NFKC differs from the character. NFKC_Casefold is that,
    // but for the characters whose `Default_Ignorable_Code_Point` is judged next.
    let mut buffer = [0u8; 4];
    if !Normalization::NfkcCasefold.is_normalized(ch.encode_utf8(&mut buffer)) {
        return IdnaProperty::Disallowed;
    }
    if is_default_ignorable(ch) || is_whitespace(ch) || is_noncharacter(c) {
        return IdnaProperty::Disallowed;
    }
    if BLOCKED.iter().any(|&(low, high)| low <= c && c <= high) {
        return IdnaProperty::Disallowed;
    }
    match category {
        GeneralCategory::LowercaseLetter
        | GeneralCategory::UppercaseLetter
        | GeneralCategory::OtherLetter
        | GeneralCategory::DecimalNumber
        | GeneralCategory::ModifierLetter
        | GeneralCategory::NonspacingMark
        | GeneralCategory::SpacingMark => IdnaProperty::PValid,
        _ => IdnaProperty::Disallowed,
    }
}

/// RFC 5892's derived property of a code point, as section 3 derives it from the properties of
/// Unicode that ltr8-unicode-identifier has.
///
/// ```
/// use ltr8_internet::{IdnaProperty, idna_property};
///
/// assert_eq!(idna_property('a'), IdnaProperty::PValid);
/// assert_eq!(idna_property('A'), IdnaProperty::Disallowed);
/// assert_eq!(idna_property('\u{200d}'), IdnaProperty::ContextJ);
/// assert_eq!(idna_property('\u{b7}'), IdnaProperty::ContextO);
/// ```
#[must_use]
pub fn idna_property(c: char) -> IdnaProperty {
    property(u32::from(c))
}

/// The version of Unicode that a host name is judged by, which is the version of
/// ltr8-unicode-identifier's tables: `"18.0"`. The library moves with each new version of Unicode,
/// and two versions of it may part on a code point assigned between them.
#[must_use]
pub fn idna_unicode_version() -> &'static str {
    Unicode::latest().version().text()
}

/// The characters of a label, and the byte each starts at.
fn label_of(label: &[u8]) -> (Vec<u32>, Vec<usize>) {
    Chars::new(label).map(|(at, c)| (c, at)).unzip()
}

/// The place, in bytes, of the first character of a label that RFC 5892 does not permit where it
/// stands, or `None`: one that is `DISALLOWED` or unassigned, or `CONTEXTJ` or `CONTEXTO` where
/// its rule (Appendix A) fails. An octet that is no UTF-8 character is one that no label holds.
///
/// A label is a U-label, in NFC. It judges the characters alone, as a host name's read does after
/// it has judged the hyphens, the leading mark and the form of the label. An A-label is judged as
/// the ASCII it is. The empty label holds no character and passes.
///
/// ```
/// use ltr8_internet::idna_character_violation;
///
/// assert_eq!(idna_character_violation("abc"), None);
/// assert_eq!(idna_character_violation("A"), Some(0));
/// assert_eq!(idna_character_violation("l\u{b7}l"), None);
/// assert_eq!(idna_character_violation("a\u{b7}l"), Some(1));
/// assert_eq!(idna_character_violation(&[b'a', 0xFF]), Some(1));
/// ```
#[must_use]
pub fn idna_character_violation<T: AsRef<[u8]> + ?Sized>(label: &T) -> Option<usize> {
    let (label, places) = label_of(label.as_ref());
    character_violation(&label).map(|at| places[at])
}

/// Whether the label holds a character of Bidi_Class `R`, `AL` or `AN`, which makes the name that
/// holds it a bidi domain name (RFC 5893 section 1.4), every label of which
/// [`idna_bidi_violation`] then judges. An octet that is no UTF-8 character has the class of a
/// paragraph separator, which is not right-to-left.
///
/// ```
/// use ltr8_internet::idna_has_right_to_left;
///
/// assert!(idna_has_right_to_left("\u{5d0}"));
/// assert!(idna_has_right_to_left("\u{661}"));
/// assert!(!idna_has_right_to_left("abc"));
/// ```
#[must_use]
pub fn idna_has_right_to_left<T: AsRef<[u8]> + ?Sized>(label: &T) -> bool {
    Chars::new(label.as_ref()).any(|(_, c)| is_right_to_left(c))
}

/// The first of the six conditions of RFC 5893 section 2 that the label breaks, or `None`. The
/// empty label breaks the first. It judges the label whether or not the rule applies to it:
/// [`idna_has_right_to_left`] says whether it does, and the rule applies to every label of such a
/// name, its ASCII labels included. An octet that is no UTF-8 character has the class of a
/// paragraph separator, which no condition admits.
///
/// ```
/// use ltr8_internet::{IdnaBidiRule, idna_bidi_violation};
///
/// assert_eq!(idna_bidi_violation("abc"), None);
/// assert_eq!(idna_bidi_violation("1abc"), Some(IdnaBidiRule::Rule1));
/// assert_eq!(idna_bidi_violation("\u{5d0}a"), Some(IdnaBidiRule::Rule2));
/// assert_eq!(idna_bidi_violation("a-").map(IdnaBidiRule::number), Some(6));
/// ```
#[must_use]
pub fn idna_bidi_violation<T: AsRef<[u8]> + ?Sized>(label: &T) -> Option<IdnaBidiRule> {
    let (label, _) = label_of(label.as_ref());
    bidi_violation(&label)
}

fn is_mark(c: u32) -> bool {
    to_char(c).is_some_and(|ch| {
        matches!(
            general_category(ch),
            GeneralCategory::NonspacingMark
                | GeneralCategory::SpacingMark
                | GeneralCategory::EnclosingMark
        )
    })
}

pub(crate) fn is_decimal_number(c: u32) -> bool {
    to_char(c).is_some_and(|ch| general_category(ch) == GeneralCategory::DecimalNumber)
}

fn joining(c: u32) -> JoiningType {
    to_char(c).map_or(JoiningType::NonJoining, joining_type)
}

fn script_is(c: u32, scripts: &[Script]) -> bool {
    to_char(c).is_some_and(|ch| scripts.contains(&Script::of(ch)))
}

/// RFC 5892 Appendix A's rule for the `CONTEXTJ` or `CONTEXTO` code point at `at`.
fn context_holds(label: &[u32], at: usize) -> bool {
    let c = label[at];
    let before = at.checked_sub(1).map(|i| label[i]);
    let after = label.get(at + 1).copied();
    match c {
        0x200C | 0x200D => {
            if before.is_some_and(|b| to_char(b).is_some_and(is_virama)) {
                return true;
            }
            if c == 0x200D {
                return false;
            }
            let mut left = at;
            while left > 0 && joining(label[left - 1]) == JoiningType::Transparent {
                left -= 1;
            }
            if left == 0
                || !matches!(
                    joining(label[left - 1]),
                    JoiningType::LeftJoining | JoiningType::DualJoining
                )
            {
                return false;
            }
            let mut right = at + 1;
            while right < label.len() && joining(label[right]) == JoiningType::Transparent {
                right += 1;
            }
            right < label.len()
                && matches!(
                    joining(label[right]),
                    JoiningType::RightJoining | JoiningType::DualJoining
                )
        }
        0x00B7 => before == Some(0x6C) && after == Some(0x6C),
        0x0375 => after.is_some_and(|a| script_is(a, &[Script::Greek])),
        0x05F3 | 0x05F4 => before.is_some_and(|b| script_is(b, &[Script::Hebrew])),
        0x30FB => label
            .iter()
            .any(|&l| script_is(l, &[Script::Hiragana, Script::Katakana, Script::Han])),
        0x0660..=0x0669 => !label.iter().any(|l| (0x06F0..=0x06F9).contains(l)),
        0x06F0..=0x06F9 => !label.iter().any(|l| (0x0660..=0x0669).contains(l)),
        _ => false,
    }
}

/// The first character of a label that it may not hold where it stands: one that is `DISALLOWED`
/// or unassigned, or `CONTEXTJ` or `CONTEXTO` where its rule fails. It is a place in characters.
pub(crate) fn character_violation(label: &[u32]) -> Option<usize> {
    (0..label.len()).find(|&at| match property(label[at]) {
        IdnaProperty::Disallowed | IdnaProperty::Unassigned => true,
        IdnaProperty::ContextJ | IdnaProperty::ContextO => !context_holds(label, at),
        _ => false,
    })
}

/// What RFC 5891 section 5.4 checks of a U-label before its characters: it is in NFC, it has no
/// `--` in its third and fourth places, no hyphen first or last, and no mark first.
pub(crate) enum Layout {
    NotNfc,
    ReservedHyphens(usize),
    LabelHyphen(usize),
    LeadingMark,
}

pub(crate) fn layout_problem(label: &[u32]) -> Option<Layout> {
    if !is_nfc(label) {
        return Some(Layout::NotNfc);
    }
    if label.len() >= 4 && label[2] == 0x2D && label[3] == 0x2D {
        return Some(Layout::ReservedHyphens(2));
    }
    if label[0] == 0x2D {
        return Some(Layout::LabelHyphen(0));
    }
    if label[label.len() - 1] == 0x2D {
        return Some(Layout::LabelHyphen(label.len() - 1));
    }
    if is_mark(label[0]) {
        return Some(Layout::LeadingMark);
    }
    None
}

/// Whether the label is in NFC. An octet of no character is a starter that composes with nothing,
/// as U+FFFF is, and stands for it.
fn is_nfc(label: &[u32]) -> bool {
    let mut buffer = [0u8; 4 * 64];
    let mut length = 0;
    for &c in label {
        let ch = to_char(c).unwrap_or('\u{FFFF}');
        if length + ch.len_utf8() > buffer.len() {
            return true;
        }
        length += ch.encode_utf8(&mut buffer[length..]).len();
    }
    // The label was written whole, so it is UTF-8.
    core::str::from_utf8(&buffer[..length]).is_ok_and(|text| Normalization::Nfc.is_normalized(text))
}

fn class(c: u32) -> BidiClass {
    to_char(c).map_or(BidiClass::ParagraphSeparator, bidi_class)
}

fn is_right_to_left(c: u32) -> bool {
    matches!(
        class(c),
        BidiClass::RightToLeft | BidiClass::ArabicLetter | BidiClass::ArabicNumber
    )
}

/// Whether the label holds a character that is `R`, `AL` or `AN`, which makes RFC 5893's rule
/// apply to every label of its name.
pub(crate) fn has_right_to_left(label: &[u32]) -> bool {
    label.iter().any(|&c| is_right_to_left(c))
}

/// Whether the label breaks one of RFC 5893 section 2's six conditions.
pub(crate) fn breaks_bidi_rule(label: &[u32]) -> bool {
    bidi_violation(label).is_some()
}

/// The first of RFC 5893 section 2's six conditions that the label breaks.
pub(crate) fn bidi_violation(label: &[u32]) -> Option<IdnaBidiRule> {
    use BidiClass::{
        ArabicLetter, ArabicNumber, BoundaryNeutral, CommonSeparator, EuropeanNumber,
        EuropeanSeparator, EuropeanTerminator, LeftToRight, NonspacingMark, OtherNeutral,
        RightToLeft,
    };
    let Some(&first) = label.first() else {
        return Some(IdnaBidiRule::Rule1);
    };
    let first = class(first);
    if !matches!(first, LeftToRight | RightToLeft | ArabicLetter) {
        return Some(IdnaBidiRule::Rule1);
    }
    let mut end = label.len();
    while end > 0 && class(label[end - 1]) == NonspacingMark {
        end -= 1;
    }
    if matches!(first, RightToLeft | ArabicLetter) {
        let allowed = |c| {
            matches!(
                c,
                RightToLeft
                    | ArabicLetter
                    | ArabicNumber
                    | EuropeanNumber
                    | EuropeanSeparator
                    | CommonSeparator
                    | EuropeanTerminator
                    | OtherNeutral
                    | BoundaryNeutral
                    | NonspacingMark
            )
        };
        if label.iter().any(|&c| !allowed(class(c))) {
            return Some(IdnaBidiRule::Rule2);
        }
        if end == 0
            || !matches!(
                class(label[end - 1]),
                RightToLeft | ArabicLetter | EuropeanNumber | ArabicNumber
            )
        {
            return Some(IdnaBidiRule::Rule3);
        }
        let has = |wanted| label.iter().any(|&c| class(c) == wanted);
        return (has(EuropeanNumber) && has(ArabicNumber)).then_some(IdnaBidiRule::Rule4);
    }
    let allowed = |c| {
        matches!(
            c,
            LeftToRight
                | EuropeanNumber
                | EuropeanSeparator
                | CommonSeparator
                | EuropeanTerminator
                | OtherNeutral
                | BoundaryNeutral
                | NonspacingMark
        )
    };
    if label.iter().any(|&c| !allowed(class(c))) {
        return Some(IdnaBidiRule::Rule5);
    }
    (end == 0 || !matches!(class(label[end - 1]), LeftToRight | EuropeanNumber))
        .then_some(IdnaBidiRule::Rule6)
}
