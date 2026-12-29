//! What ltr8-internet states to the shared reader of case format version 3: its formats, how
//! each is made from a case's options, every entry point of each, its values both ways, its
//! refusals, and the figures of a run of the hub's suite. This is the one file of the suite's
//! reader that names the library.

// A read's closures name the library's functions by a call: their generic text types are
// inferred from it.
#![allow(clippy::redundant_closure)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ltr8_internet::{
    AddressConstraint, AddressParserError, AddressReason, BuildError, EuiError, EuiFormat,
    EuiReason, EuiWidth, ExpansionError, ExpansionReason, Host, HostError, HostFormat, HostKind,
    HostName, HostNameConstraint, HostNameFormat, HostNameParserError, HostNameReason, HostParts,
    HostPort, HostPortConstraint, HostPortFormat, HostPortParserError, HostPortReason, HostReason,
    Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat, Ipv6Network,
    Ipv6NetworkFormat, Iri, IriConstraint, IriFormat, IriGrammar, IriParserError, IriParts,
    IriReason, Mailbox, MailboxConstraint, MailboxFormat, MailboxParserError, MailboxReason,
    NetworkConstraint, NetworkParserError, NetworkReason, PunycodeError, PunycodeLimit,
    PunycodeReason, UnwritableReason, UriTemplate, UriTemplateConstraint, UriTemplateFormat,
    UriTemplateParserError, UriTemplateReason, decode_punycode, encode_punycode,
};
use serde_json::{Map, Value, json};

#[path = "counts.rs"]
mod counts;

use crate::asks;
use crate::reader::adapter::{
    Adapter, Handed, Kind, Listing, Made, MadeRefusal, Member, Options, Pin, PortError, Refusal,
    Said, Section, Shape, Unstated, WriteEntry, WriteText, any_shape, boolean_shape, handing,
    integer_shape, text_shape,
};
use crate::reader::json::Json;
use crate::reader::judge::{Asks, Format};
use crate::reader::suite::Case;

// Each format's `STANDARD` is a `const` item, which these compile only where it is.
const _: Ipv4AddressFormat = Ipv4AddressFormat::STANDARD;
const _: Ipv6AddressFormat = Ipv6AddressFormat::STANDARD;
const _: Ipv4NetworkFormat = Ipv4NetworkFormat::STANDARD;
const _: Ipv6NetworkFormat = Ipv6NetworkFormat::STANDARD;
const _: EuiFormat = EuiFormat::STANDARD;
const _: HostNameFormat = HostNameFormat::STANDARD;
const _: HostFormat = HostFormat::STANDARD;
const _: HostPortFormat = HostPortFormat::STANDARD;
const _: MailboxFormat = MailboxFormat::STANDARD;
const _: IriFormat = IriFormat::STANDARD;
const _: UriTemplateFormat = UriTemplateFormat::STANDARD;

/// Of each type of the crate a read answers, its public functions and constants.
fn value_members() -> Vec<(&'static str, &'static [(&'static str, Member)])> {
    vec![
        (
            "HostName",
            &[
                ("ascii", Member::Asked),
                ("unicode", Member::Asked),
                ("is_internationalized", Member::Asked),
            ],
        ),
        (
            "HostPort",
            &[
                ("new", Member::Asked),
                ("host", Member::Asked),
                ("port", Member::Asked),
            ],
        ),
        (
            "Mailbox",
            &[("local_part", Member::Asked), ("domain", Member::Asked)],
        ),
        (
            "Iri",
            &[
                ("scheme", Member::Asked),
                ("userinfo", Member::Asked),
                ("host", Member::Asked),
                ("host_kind", Member::Asked),
                ("port", Member::Asked),
                ("path", Member::Asked),
                ("query", Member::Asked),
                ("fragment", Member::Asked),
                ("is_relative", Member::Asked),
            ],
        ),
    ]
}

/// The adapter of the port.
pub fn adapter() -> Adapter {
    Adapter {
        hub: "ltr8-internet",
        source: &["src"],
        crate_name: "ltr8_internet",
        variable: "LTR8_HUB_INTERNET",
        pin: Pin {
            script: "scripts/fetch-references.sh",
            name: "HUB_PIN",
        },
        formats: vec![
            ipv4(),
            ipv6(),
            cidr4(),
            cidr6(),
            cidr4_network(),
            cidr6_network(),
            eui(),
            eui64(),
            host_name(),
            host(),
            host_port(),
            mailbox(),
            reference("uri-reference", IriGrammar::Uri),
            reference("iri-reference", IriGrammar::Iri),
            template(),
            expansion(),
            punycode(),
        ],
        declared: vec![
            (
                "lone_surrogates",
                "a Rust string is UTF-8, which holds no lone surrogate",
            ),
            (
                "NOT_UNICODE",
                "a Rust string holds no lone surrogate for an expansion to refuse",
            ),
            (
                "CODE_POINT",
                "a Rust string holds no lone surrogate for a write of Punycode to refuse",
            ),
            (
                "other_family_network",
                "an option of an Ipv4Network or an Ipv6Network holds no network of the other \
                 family",
            ),
        ],
        own: vec![("other_family_network", other_family)],
        sections: vec![
            (
                "What a refusal holds",
                Section::Asked(&[
                    ("uri-reference: held by an altered read", 8886),
                    ("iri-reference: held by an altered read", 10302),
                ]),
            ),
            (
                "The formats",
                Section::Nothing(
                    "its table names the formats and the shape of each value, which the reader \
                     holds through the listing and each value it compares",
                ),
            ),
            (
                "A write",
                Section::Asked(&[
                    ("ipv4: write(String) again", 53),
                    ("cidr4-network: write(String) again", 46),
                    ("host-name: write(String) again", 4),
                    ("host-port: write(String) again", 51),
                    ("punycode: encode_punycode(String)", 141),
                    ("uri-template-expansion: expand(String)", 661),
                ]),
            ),
            (
                "The length of a text",
                Section::Nothing(
                    "its table states again the defaults of max_length that the table of the \
                     ceilings states, which the reader reads",
                ),
            ),
            (
                "The reasons",
                Section::Nothing(
                    "its tables are read as tables of names and held to the listing both ways; \
                     its order of judgement and its indexes are the cases' answers",
                ),
            ),
            (
                "The options",
                Section::Nothing(
                    "its table is read as a table of names and held to the listing both ways",
                ),
            ),
            (
                "The choices",
                Section::Nothing(
                    "its table names the cases that rest on a choice outside the families of \
                     choice-, each judged by its stated answer as every case is",
                ),
            ),
            (
                "The Unicode version",
                Section::Nothing(
                    "it states the versions of Unicode a host name's verdict reads, between \
                     which no case's answer moves; the port's test surface holds its own",
                ),
            ),
            (
                "Disputed cases",
                Section::Nothing(
                    "it names the directory of the cases a port disputes, of which there are \
                     none, and which is no part of the suite",
                ),
            ),
            (
                "The tools",
                Section::Nothing("it states how the hub writes and checks its suite"),
            ),
        ],
        differences: vec![],
        counts: counts::COUNTS,
        untabled: vec![("constraint zero_host_bits", "The options")],
        uncased: vec![
            ("host", "BIDI_RULE", HOST_UNCASED),
            ("host", "LEADING_COMBINING_MARK", HOST_UNCASED),
            ("host", "NAME_TOO_LONG", HOST_UNCASED),
            ("host", "NOT_AN_A_LABEL", HOST_UNCASED),
            (
                "uri-reference",
                "NOT_UCSCHAR",
                "a reason of the IRI grammar, which the URI's refuses first as NON_ASCII",
            ),
            (
                "uri-reference",
                "PRIVATE_USE",
                "a reason of the IRI grammar, which the URI's refuses first as NON_ASCII",
            ),
            (
                "iri-reference",
                "NON_ASCII",
                "a reason of the URI grammar alone, which the IRI's reads",
            ),
        ],
        set_aside: vec![
            ("IdnaBidiRule", IDNA_LABEL),
            ("IdnaProperty", IDNA_CHARACTER),
            ("idna_bidi_violation", IDNA_LABEL),
            ("idna_character_violation", IDNA_LABEL),
            ("idna_has_right_to_left", IDNA_LABEL),
            ("idna_property", IDNA_CHARACTER),
            ("idna_unicode_version", IDNA_CHARACTER),
        ],
        debug_by_hand: vec![],
        debug_in_macro: vec![
            ("AddressParserError", "refusal_error"),
            ("HostNameParserError", "refusal_error"),
        ],
        value_members: value_members(),
        port_tests: vec![],
    }
}

const HOST_UNCASED: &str = "a reason of a name, which host-name's cases state; a host is read as a \
                            name by the same read";

const IDNA_LABEL: &str = "a question of IDNA2008 of one label, which no format of the hub asks: \
                          the port's test idna_questions holds it";
const IDNA_CHARACTER: &str = "a question of IDNA2008 of one code point or of its Unicode, which no \
                              format of the hub asks: the port's test surface holds it";

/// Whether a case's `within` or `excluding` names a network of the other family than its
/// format's: one holding a `:` for IPv4, one holding none for IPv6.
fn other_family(case: &crate::reader::suite::Case) -> bool {
    let six = match case.format.as_str() {
        "ipv4" | "cidr4-network" => false,
        "ipv6" | "cidr6-network" => true,
        _ => return false,
    };
    ["within", "excluding"].iter().any(|name| {
        case.option(name)
            .and_then(Json::as_array)
            .is_some_and(|texts| {
                texts
                    .iter()
                    .any(|t| t.as_str().is_some_and(|t| t.contains(':') != six))
            })
    })
}

fn address_reason(x: AddressReason) -> &'static str {
    match x {
        AddressReason::UnexpectedCharacter => "UNEXPECTED_CHARACTER",
        AddressReason::UnexpectedEnd => "UNEXPECTED_END",
        AddressReason::LeadingZero => "LEADING_ZERO",
        AddressReason::OctetAbove255 => "OCTET_ABOVE_255",
        AddressReason::OctetCount => "OCTET_COUNT",
        AddressReason::GroupTooLong => "GROUP_TOO_LONG",
        AddressReason::GroupCount => "GROUP_COUNT",
        AddressReason::SecondCompression => "SECOND_COMPRESSION",
        _ => "a name this adapter does not know",
    }
}

fn address_constraint(x: AddressConstraint) -> &'static str {
    match x {
        AddressConstraint::Within => "within",
        AddressConstraint::Excluding => "excluding",
        _ => "a name this adapter does not know",
    }
}

fn unwritable_reason(x: UnwritableReason) -> &'static str {
    match x {
        UnwritableReason::EuiWidth => "EUI_WIDTH",
        UnwritableReason::PrefixLength => "PREFIX_LENGTH",
        _ => "a name this adapter does not know",
    }
}

fn eui_reason(x: EuiReason) -> &'static str {
    match x {
        EuiReason::Digit => "DIGIT",
        EuiReason::Separator => "SEPARATOR",
        EuiReason::Length => "LENGTH",
        _ => "a name this adapter does not know",
    }
}

fn host_reason(x: HostReason) -> &'static str {
    match x {
        HostReason::ZoneIdentifier => "ZONE_IDENTIFIER",
        HostReason::NotIpv6 => "NOT_IPV6",
        HostReason::NotIpv4 => "NOT_IPV4",
        HostReason::Empty => "EMPTY",
        HostReason::PercentEncoded => "PERCENT_ENCODED",
        HostReason::TrailingDot => "TRAILING_DOT",
        HostReason::EmptyLabel => "EMPTY_LABEL",
        HostReason::NotAnALabel => "NOT_AN_A_LABEL",
        HostReason::LabelCharacter => "LABEL_CHARACTER",
        HostReason::LabelHyphen => "LABEL_HYPHEN",
        HostReason::ReservedHyphens => "RESERVED_HYPHENS",
        HostReason::NotNfc => "NOT_NFC",
        HostReason::LeadingCombiningMark => "LEADING_COMBINING_MARK",
        HostReason::CharacterNotPermitted => "CHARACTER_NOT_PERMITTED",
        HostReason::LabelTooLong => "LABEL_TOO_LONG",
        HostReason::LastLabelDigit => "LAST_LABEL_DIGIT",
        HostReason::BidiRule => "BIDI_RULE",
        HostReason::NameTooLong => "NAME_TOO_LONG",
        _ => "a name this adapter does not know",
    }
}

fn host_name_reason(x: HostNameReason) -> &'static str {
    match x {
        HostNameReason::Empty => "EMPTY",
        HostNameReason::PercentEncoded => "PERCENT_ENCODED",
        HostNameReason::TrailingDot => "TRAILING_DOT",
        HostNameReason::EmptyLabel => "EMPTY_LABEL",
        HostNameReason::NotAnALabel => "NOT_AN_A_LABEL",
        HostNameReason::LabelCharacter => "LABEL_CHARACTER",
        HostNameReason::LabelHyphen => "LABEL_HYPHEN",
        HostNameReason::ReservedHyphens => "RESERVED_HYPHENS",
        HostNameReason::NotNfc => "NOT_NFC",
        HostNameReason::LeadingCombiningMark => "LEADING_COMBINING_MARK",
        HostNameReason::CharacterNotPermitted => "CHARACTER_NOT_PERMITTED",
        HostNameReason::LabelTooLong => "LABEL_TOO_LONG",
        HostNameReason::LastLabelDigit => "LAST_LABEL_DIGIT",
        HostNameReason::BidiRule => "BIDI_RULE",
        HostNameReason::NameTooLong => "NAME_TOO_LONG",
        _ => "a name this adapter does not know",
    }
}

fn host_name_constraint(x: HostNameConstraint) -> &'static str {
    match x {
        HostNameConstraint::AllowIdn => "allow_idn",
        _ => "a name this adapter does not know",
    }
}

fn host_port_constraint(x: HostPortConstraint) -> &'static str {
    match x {
        HostPortConstraint::AllowIdn => "allow_idn",
        HostPortConstraint::AllowNoPort => "allow_no_port",
        HostPortConstraint::MinPort => "min_port",
        HostPortConstraint::MaxPort => "max_port",
        _ => "a name this adapter does not know",
    }
}

fn iri_reason(x: IriReason) -> &'static str {
    match x {
        IriReason::NonAscii => "NON_ASCII",
        IriReason::Character => "CHARACTER",
        IriReason::PercentEncoding => "PERCENT_ENCODING",
        IriReason::PrivateUse => "PRIVATE_USE",
        IriReason::NotUcschar => "NOT_UCSCHAR",
        IriReason::UnclosedIpLiteral => "UNCLOSED_IP_LITERAL",
        IriReason::AfterIpLiteral => "AFTER_IP_LITERAL",
        IriReason::Ipv6Address => "IPV6_ADDRESS",
        IriReason::IpFuture => "IP_FUTURE",
        IriReason::Port => "PORT",
        IriReason::ColonInFirstSegment => "COLON_IN_FIRST_SEGMENT",
        _ => "a name this adapter does not know",
    }
}

fn iri_constraint(x: IriConstraint) -> &'static str {
    match x {
        IriConstraint::MinLength => "min_length",
        IriConstraint::MaxLength => "max_length",
        IriConstraint::AllowRelative => "allow_relative",
        IriConstraint::Schemes => "schemes",
        IriConstraint::AllowFragment => "allow_fragment",
        _ => "a name this adapter does not know",
    }
}

fn mailbox_reason(x: MailboxReason) -> &'static str {
    match x {
        MailboxReason::MissingAt => "MISSING_AT",
        MailboxReason::SecondAt => "SECOND_AT",
        MailboxReason::EmptyLocalPart => "EMPTY_LOCAL_PART",
        MailboxReason::EmptyDomain => "EMPTY_DOMAIN",
        MailboxReason::EmptyAtom => "EMPTY_ATOM",
        MailboxReason::Character => "CHARACTER",
        MailboxReason::LocalPartTooLong => "LOCAL_PART_TOO_LONG",
        MailboxReason::Domain => "DOMAIN",
        MailboxReason::DomainTooLong => "DOMAIN_TOO_LONG",
        _ => "a name this adapter does not know",
    }
}

fn mailbox_constraint(x: MailboxConstraint) -> &'static str {
    match x {
        MailboxConstraint::MinLength => "min_length",
        MailboxConstraint::MaxLength => "max_length",
        _ => "a name this adapter does not know",
    }
}

fn network_reason(x: NetworkReason) -> &'static str {
    match x {
        NetworkReason::Slash => "SLASH",
        NetworkReason::PrefixLength => "PREFIX_LENGTH",
        NetworkReason::PrefixAboveWidth => "PREFIX_ABOVE_WIDTH",
        NetworkReason::Address => "ADDRESS",
        _ => "a name this adapter does not know",
    }
}

fn network_constraint(x: NetworkConstraint) -> &'static str {
    match x {
        NetworkConstraint::MinPrefix => "min_prefix",
        NetworkConstraint::MaxPrefix => "max_prefix",
        NetworkConstraint::Within => "within",
        NetworkConstraint::Excluding => "excluding",
        _ => "a name this adapter does not know",
    }
}

fn punycode_reason(x: PunycodeReason) -> &'static str {
    match x {
        PunycodeReason::NotBasic => "NOT_BASIC",
        PunycodeReason::Digit => "DIGIT",
        PunycodeReason::Truncated => "TRUNCATED",
        PunycodeReason::Overflow => "OVERFLOW",
        PunycodeReason::CodePoint => "CODE_POINT",
        _ => "a name this adapter does not know",
    }
}

fn punycode_limit(x: PunycodeLimit) -> &'static str {
    match x {
        PunycodeLimit::TooLong => "TOO_LONG",
        _ => "a name this adapter does not know",
    }
}

fn uri_template_reason(x: UriTemplateReason) -> &'static str {
    match x {
        UriTemplateReason::Literal => "LITERAL",
        UriTemplateReason::NotUcschar => "NOT_UCSCHAR",
        UriTemplateReason::PercentEncoding => "PERCENT_ENCODING",
        UriTemplateReason::UnclosedExpression => "UNCLOSED_EXPRESSION",
        UriTemplateReason::ReservedOperator => "RESERVED_OPERATOR",
        UriTemplateReason::VariableName => "VARIABLE_NAME",
        UriTemplateReason::Modifier => "MODIFIER",
        _ => "a name this adapter does not know",
    }
}

fn uri_template_constraint(x: UriTemplateConstraint) -> &'static str {
    match x {
        UriTemplateConstraint::MinLength => "min_length",
        UriTemplateConstraint::MaxLength => "max_length",
        UriTemplateConstraint::MaxLevel => "max_level",
        _ => "a name this adapter does not know",
    }
}

fn expansion_reason(x: ExpansionReason) -> &'static str {
    match x {
        ExpansionReason::PrefixOfComposite => "PREFIX_OF_COMPOSITE",
        _ => "a name this adapter does not know",
    }
}

fn host_port_reason(x: HostPortReason) -> &'static str {
    match x {
        HostPortReason::UnclosedIpLiteral => "UNCLOSED_IP_LITERAL",
        HostPortReason::AfterIpLiteral => "AFTER_IP_LITERAL",
        HostPortReason::UnbracketedIpv6 => "UNBRACKETED_IPV6",
        HostPortReason::Host(_) => "HOST",
        HostPortReason::HostTooLong => "HOST_TOO_LONG",
        HostPortReason::Port => "PORT",
        HostPortReason::PortRange => "PORT_RANGE",
        _ => "a name this adapter does not know",
    }
}

/// A syntax refusal whose index may be none.
fn syntax(name: &str, index: Option<usize>) -> Said {
    let said = Said::new(Kind::Syntax, name);
    match index {
        Some(i) => said.index(i),
        None => said,
    }
}

impl PortError for AddressParserError {
    fn said(&self) -> Said {
        match *self {
            AddressParserError::Syntax { reason, index, .. } => {
                Said::new(Kind::Syntax, address_reason(reason)).index(index)
            }
            AddressParserError::Constraint { constraint, .. } => {
                Said::new(Kind::Constraint, address_constraint(constraint))
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for NetworkParserError {
    fn said(&self) -> Said {
        match *self {
            NetworkParserError::Syntax { reason, index, .. } => {
                Said::new(Kind::Syntax, network_reason(reason)).index(index)
            }
            NetworkParserError::HostBits { .. } => Said::new(Kind::Constraint, "zero_host_bits"),
            NetworkParserError::Bound {
                constraint, bound, ..
            } => Said::new(Kind::Constraint, network_constraint(constraint)).bound(json!(bound)),
            NetworkParserError::Constraint { constraint, .. } => {
                Said::new(Kind::Constraint, network_constraint(constraint))
            }
            NetworkParserError::Unwritable { reason, .. } => {
                Said::new(Kind::Unwritable, unwritable_reason(reason))
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for EuiError {
    fn said(&self) -> Said {
        match *self {
            EuiError::Syntax { reason, index, .. } => {
                Said::new(Kind::Syntax, eui_reason(reason)).index(index)
            }
            EuiError::Unwritable { reason, .. } => {
                Said::new(Kind::Unwritable, unwritable_reason(reason))
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for HostNameParserError {
    fn said(&self) -> Said {
        match *self {
            HostNameParserError::Syntax { reason, index, .. } => {
                syntax(host_name_reason(reason), index)
            }
            HostNameParserError::Constraint { constraint, .. } => {
                Said::new(Kind::Constraint, host_name_constraint(constraint))
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for HostError {
    fn said(&self) -> Said {
        match *self {
            HostError::Syntax { reason, index, .. } => syntax(host_reason(reason), index),
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for HostPortParserError {
    fn said(&self) -> Said {
        match *self {
            HostPortParserError::Syntax { reason, index, .. } => {
                syntax(host_port_reason(reason), index)
            }
            HostPortParserError::Constraint { constraint, .. } => {
                Said::new(Kind::Constraint, host_port_constraint(constraint))
            }
            HostPortParserError::Bound {
                constraint, bound, ..
            } => Said::new(Kind::Constraint, host_port_constraint(constraint)).bound(json!(bound)),
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for MailboxParserError {
    fn said(&self) -> Said {
        match *self {
            MailboxParserError::Syntax { reason, index, .. } => {
                syntax(mailbox_reason(reason), index)
            }
            MailboxParserError::Length {
                constraint,
                count,
                bound,
                ..
            } => Said::new(Kind::Constraint, mailbox_constraint(constraint))
                .count(Some(count))
                .bound(json!(bound)),
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for IriParserError {
    fn said(&self) -> Said {
        match *self {
            IriParserError::Syntax { reason, index, .. } => {
                Said::new(Kind::Syntax, iri_reason(reason)).index(index)
            }
            IriParserError::Length {
                constraint,
                count,
                bound,
                ..
            } => Said::new(Kind::Constraint, iri_constraint(constraint))
                .count(Some(count))
                .bound(json!(bound)),
            IriParserError::Constraint {
                constraint,
                scheme_end,
                ..
            } => Said::new(Kind::Constraint, iri_constraint(constraint))
                .figure("scheme_end", json!(scheme_end)),
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for UriTemplateParserError {
    fn said(&self) -> Said {
        match *self {
            UriTemplateParserError::Syntax { reason, index, .. } => {
                Said::new(Kind::Syntax, uri_template_reason(reason)).index(index)
            }
            UriTemplateParserError::Length {
                constraint,
                count,
                bound,
                ..
            } => Said::new(Kind::Constraint, uri_template_constraint(constraint))
                .count(Some(count))
                .bound(json!(bound)),
            UriTemplateParserError::Bound {
                constraint, bound, ..
            } => {
                Said::new(Kind::Constraint, uri_template_constraint(constraint)).bound(json!(bound))
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for ExpansionError {
    fn said(&self) -> Said {
        match *self {
            ExpansionError::Refused { reason, index, .. } => {
                Said::new(Kind::Unwritable, expansion_reason(reason)).index(index)
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

impl PortError for PunycodeError {
    fn said(&self) -> Said {
        match *self {
            PunycodeError::Syntax { reason, index, .. } => syntax(punycode_reason(reason), index),
            PunycodeError::Limit {
                limit,
                bound,
                index,
                ..
            } => {
                let said = Said::new(Kind::Limit, punycode_limit(limit)).bound(json!(bound));
                match index {
                    Some(i) => said.index(i),
                    None => said,
                }
            }
            _ => Said::new(Kind::Syntax, "a refusal this adapter does not know"),
        }
    }
}

/// The variants of an error type, each with its kind.
fn refusals(type_name: &'static str, rows: &[(Kind, &'static str)]) -> Vec<Refusal> {
    rows.iter()
        .map(|&(kind, variant)| Refusal {
            kind,
            type_name,
            variant,
            names: &[],
            stands: false,
        })
        .collect()
}

// The options of a case, as the library takes them.

const OTHER_FAMILY: &str = "a network of the other family, which the format's network type does \
                            not hold";

/// An integer type of the library's options, by its name and range.
trait Width: TryFrom<i64> {
    const NAME: &'static str;
    const MAX: u64;
}

impl Width for u8 {
    const NAME: &'static str = "u8";
    const MAX: u64 = u8::MAX as u64;
}

impl Width for u16 {
    const NAME: &'static str = "u16";
    const MAX: u64 = u16::MAX as u64;
}

impl Width for u64 {
    const NAME: &'static str = "u64";
    const MAX: u64 = u64::MAX;
}

fn option<'a>(options: Option<&'a Options>, name: &str) -> Option<&'a Json> {
    options.and_then(|o| o.get(name))
}

/// The options a format takes, of which a case states no other.
fn known(options: Option<&Options>, names: &[&str]) {
    for name in options.into_iter().flatten().map(|(n, _)| n) {
        assert!(
            names.contains(&name.as_str()),
            "the option {name} is none this adapter knows of the format"
        );
    }
}

fn boolean(options: Option<&Options>, name: &str) -> Option<bool> {
    option(options, name).map(|v| {
        v.as_bool()
            .unwrap_or_else(|| panic!("{name} is {v}, no boolean"))
    })
}

/// An integer option in the library's type, or why the type cannot hold it.
fn integer<T: Width>(options: Option<&Options>, name: &'static str) -> Result<Option<T>, Unstated> {
    match option(options, name) {
        None => Ok(None),
        Some(v) => {
            let n = v
                .as_i64()
                .unwrap_or_else(|| panic!("{name} is {v}, no integer"));
            T::try_from(n).map(Some).map_err(|_| {
                if n < 0 {
                    Unstated::BelowZero { ty: T::NAME }
                } else {
                    Unstated::Outside {
                        option: name,
                        ty: T::NAME,
                        min: 0,
                        max: T::MAX,
                    }
                }
            })
        }
    }
}

fn texts(options: Option<&Options>, name: &str) -> Option<Vec<String>> {
    option(options, name).map(|v| {
        v.as_array()
            .unwrap_or_else(|| panic!("{name} is {v}, no list"))
            .iter()
            .map(|t| {
                t.as_str()
                    .unwrap_or_else(|| panic!("{name} holds {t}, no text"))
                    .to_string()
            })
            .collect()
    })
}

fn made<F>(built: Result<F, BuildError>) -> Made<F> {
    match built {
        Ok(format) => Made::Format(format),
        Err(error) => Made::Refused(MadeRefusal::of(&error)),
    }
}

/// The accessors and the builder of a format, which make and rebuilt ask, and no entry point.
const MADE_BY: &str = "made by the builder, and read back by rebuilt from its accessors";

/// The format of no option, which `f.standard` states and the run asks.
const ASKED_AS_STANDARD: &str = "the format of no option, which the run asks of each case of none \
                                 as the standard";

/// The accessors and the builder of a format, and the format of no option, which the run asks as
/// the standard.
fn made_members(names: &[&'static str]) -> Vec<(&'static str, &'static str)> {
    names
        .iter()
        .map(|m| {
            (
                *m,
                if *m == "STANDARD" {
                    ASKED_AS_STANDARD
                } else {
                    MADE_BY
                },
            )
        })
        .collect()
}

fn hex(octets: &[u8]) -> String {
    octets.iter().fold(String::new(), |mut out, o| {
        let _ = write!(out, "{o:02x}");
        out
    })
}

fn unhex(text: &str) -> Result<Vec<u8>, &'static str> {
    if text.len() % 2 != 0 {
        return Err("octets of an odd number of digits");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "no base16 octets"))
        .collect()
}

fn text_of(value: &Json) -> Result<&str, &'static str> {
    value
        .as_str()
        .ok_or("a text no Rust string holds, or no text")
}

fn listing(
    options: &[(&'static str, Shape)],
    reasons: &[(&'static str, bool)],
    constraints: &[&'static str],
) -> Listing {
    Listing {
        options: options.to_vec(),
        reasons: reasons.to_vec(),
        constraints: constraints.to_vec(),
        value: Some(any_shape),
        writes: true,
        writes_value: true,
        reads_text: true,
        ..Listing::default()
    }
}

/// The reads every format has, of a text and of octets, each with its quiet read and its check.
macro_rules! reads {
    ($fields:expr) => {
        vec![
            asks!(read_str, $fields => |f, t| f.read(t)),
            asks!(read_octets, $fields => |f, t| f.read(t)),
            asks!(quiet_str, $fields => |f, t| f.try_read(t)),
            asks!(quiet_octets, $fields => |f, t| f.try_read(t)),
            asks!(check_str => |f, t| f.is_valid(t)),
            asks!(check_octets => |f, t| f.is_valid(t)),
            asks!(borrowed_str => |f, t| f.read_str(t)),
            asks!(borrowed_octets => |f, t| f.read_str(t).map(str::as_bytes)),
            asks!(quiet_borrowed_str => |f, t| f.try_read_str(t)),
            asks!(quiet_borrowed_octets => |f, t| f.try_read_str(t).map(str::as_bytes)),
        ]
    };
}

/// The four reads by a value function, each handed the parts alone, or the text read as well.
macro_rules! by_value {
    ($f:ident, alone |$($p:ident),+| $parts:expr) => {{
        $f.reads.push(asks!(by_value_str(Handed::ValueAlone) => |f, t, k| f.read_value(t,
            |$($p),+| k($parts))));
        $f.reads.push(asks!(by_value_octets(Handed::ValueAlone) => |f, t, k| f.read_value(t,
            |$($p),+| k($parts))));
        $f.reads.push(asks!(quiet_by_value_str(Handed::ValueAlone) => |f, t, k| f.try_read_value(t,
            |$($p),+| k($parts))));
        $f.reads.push(asks!(quiet_by_value_octets(Handed::ValueAlone) => |f, t, k|
            f.try_read_value(t, |$($p),+| k($parts))));
    }};
    ($f:ident, part |$($p:ident),+| $parts:expr) => {{
        $f.reads.push(asks!(by_value_str(Handed::PartOrNone) => |f, t, k| f.read_value(t,
            |$($p),+| k($parts))));
        $f.reads.push(asks!(by_value_octets(Handed::PartOrNone) => |f, t, k| f.read_value(t,
            |$($p),+| k($parts))));
        $f.reads.push(asks!(quiet_by_value_str(Handed::PartOrNone) => |f, t, k|
            f.try_read_value(t, |$($p),+| k($parts))));
        $f.reads.push(asks!(quiet_by_value_octets(Handed::PartOrNone) => |f, t, k|
            f.try_read_value(t, |$($p),+| k($parts))));
    }};
    ($f:ident, text $given:ident, |$($p:ident),+| $parts:expr) => {{
        $f.reads.push(asks!(by_value_str(Handed::Text) => |f, t, k| f.read_value(t,
            |$($p),+| k(handing($parts, $given.as_bytes())))));
        $f.reads.push(asks!(by_value_octets(Handed::Text) => |f, t, k| f.read_value(t,
            |$($p),+| k(handing($parts, $given.as_bytes())))));
        $f.reads.push(asks!(quiet_by_value_str(Handed::Text) => |f, t, k| f.try_read_value(t,
            |$($p),+| k(handing($parts, $given.as_bytes())))));
        $f.reads.push(asks!(quiet_by_value_octets(Handed::Text) => |f, t, k| f.try_read_value(t,
            |$($p),+| k(handing($parts, $given.as_bytes())))));
    }};
}

// The addresses.

const ADDRESS4: [(&str, bool); 5] = [
    ("UNEXPECTED_CHARACTER", true),
    ("UNEXPECTED_END", true),
    ("LEADING_ZERO", true),
    ("OCTET_ABOVE_255", true),
    ("OCTET_COUNT", true),
];
const ADDRESS6: [(&str, bool); 8] = [
    ("UNEXPECTED_CHARACTER", true),
    ("UNEXPECTED_END", true),
    ("LEADING_ZERO", true),
    ("OCTET_ABOVE_255", true),
    ("OCTET_COUNT", true),
    ("GROUP_TOO_LONG", true),
    ("GROUP_COUNT", true),
    ("SECOND_COMPRESSION", true),
];

macro_rules! address {
    (
        $fn:ident, $name:literal, $format:ident, $network:ident, $addr:ident, $bits:ident,
        $width:literal, $reasons:expr
    ) => {
        fn $fn() -> Box<dyn Asks> {
            fn make(options: Option<&Options>) -> Made<$format> {
                known(options, &["within", "excluding"]);
                let mut b = $format::builder();
                for (name, within) in [("within", true), ("excluding", false)] {
                    if let Some(list) = texts(options, name) {
                        let mut networks = Vec::new();
                        for t in &list {
                            match $network::parse(t.as_str()) {
                                Ok(n) => networks.push(n),
                                Err(_) => {
                                    return Made::Unstated(Unstated::OfType {
                                        option: name,
                                        why: OTHER_FAMILY,
                                    });
                                }
                            }
                        }
                        b = if within {
                            b.within(&networks)
                        } else {
                            b.excluding(&networks)
                        };
                    }
                }
                made(b.build())
            }
            fn value(v: &Json) -> Result<$addr, &'static str> {
                let octets: [u8; $width] = unhex(text_of(v)?)?
                    .try_into()
                    .map_err(|_| "octets of another width")?;
                Ok($addr::from(octets))
            }
            fn fields(v: &$addr) -> Json {
                json!(hex(&v.octets()))
            }
            let l = listing(
                &[("within", text_shape as Shape), ("excluding", text_shape)],
                &$reasons,
                &["within", "excluding"],
            );
            let mut f = Format::new($name, l, make, value, fields);
            f.options_refusal = "BuildError";
            f.standard = Some(("STANDARD", $format::STANDARD));
            f.rebuilt = Some(|f| {
                let mut b = $format::builder();
                if let Some(n) = f.within() {
                    b = b.within(n);
                }
                if let Some(n) = f.excluding() {
                    b = b.excluding(n);
                }
                b.build().expect("the options of a format make it again")
            });
            f.reads = reads!(fields);
            by_value!(f, alone |bits| json!(hex(&bits.to_be_bytes())));
            let write: WriteEntry<$format, $addr> = asks!(write | f, v, s | f.write(s, *v));
            f.writes
                .push(asks!(check write, value => |f, v| f.is_writable(*v)));
            let parts: fn(&$addr) -> Option<$bits> = |v| Some($bits::from(*v));
            let write: WriteEntry<$format, $addr> =
                asks!(parts parts => |f, p, s| f.write_parts(s, *p));
            f.writes
                .push(asks!(check write, parts parts => |f, p| f.is_writable_parts(*p)));
            let text: WriteText<$format> = asks!(text | f, t, s | f.write_str(s, t));
            f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
            f.refusals = refusals(
                "AddressParserError",
                &[(Kind::Syntax, "Syntax"), (Kind::Constraint, "Constraint")],
            );
            f.unasked = made_members(&["builder", "STANDARD", "within", "excluding"]);
            f.reaches = vec![
                concat!(stringify!($format), "Builder"),
                stringify!($network),
                "BuildError",
                "Sink",
                "AddressReason",
                "AddressConstraint",
            ];
            Box::new(f)
        }
    };
}

address!(
    ipv4,
    "ipv4",
    Ipv4AddressFormat,
    Ipv4Network,
    Ipv4Addr,
    u32,
    4,
    ADDRESS4
);
address!(
    ipv6,
    "ipv6",
    Ipv6AddressFormat,
    Ipv6Network,
    Ipv6Addr,
    u128,
    16,
    ADDRESS6
);

// The networks.

const NETWORK: [(&str, bool); 4] = [
    ("SLASH", true),
    ("PREFIX_LENGTH", true),
    ("PREFIX_ABOVE_WIDTH", true),
    ("ADDRESS", true),
];

/// A network as the hub states it.
fn network_json(octets: &[u8], length: u8) -> Json {
    json!({"address": hex(octets), "prefix_length": length})
}

macro_rules! network_value {
    ($network:ident, $addr:ident, $width:literal) => {
        |v: &Json| -> Result<$network, &'static str> {
            let address = v.get("address").ok_or("no address")?;
            let octets: [u8; $width] = unhex(text_of(address)?)?
                .try_into()
                .map_err(|_| "octets of another width")?;
            let length = v
                .get("prefix_length")
                .and_then(Json::as_u64)
                .ok_or("no prefix length")?;
            let length = u8::try_from(length).map_err(|_| "a prefix length no u8 holds")?;
            $network::new($addr::from(octets), length).map_err(|_| "a prefix length past the width")
        }
    };
}

macro_rules! cidr {
    ($fn:ident, $name:literal, $network:ident, $addr:ident, $width:literal) => {
        /// The plain network: the network's own read, check and text, which keep its host bits
        /// and take no option. Its format is none: these are the network type's own functions.
        fn $fn() -> Box<dyn Asks> {
            fn make(options: Option<&Options>) -> Made<()> {
                known(options, &[]);
                Made::Format(())
            }
            fn fields(v: &$network) -> Json {
                network_json(&v.address().octets(), v.prefix_length())
            }
            let mut l = listing(&[], &NETWORK, &[]);
            l.value = Some(any_shape);
            let mut f = Format::new($name, l, make, network_value!($network, $addr, $width), fields);
            f.reads.push(asks!(read_str, fields => |f, t| $network::parse(t)));
            f.reads.push(asks!(read_octets, fields => |f, t| $network::parse(t)));
            f.reads.push(asks!(check_str => |f, t| $network::is_valid(t)));
            f.reads.push(asks!(check_octets => |f, t| $network::is_valid(t)));
            f.receiver = Some(std::any::type_name::<$network>());
            f.reads
                .push(asks!(read_str, fields => |f, t| $network::from_str(t)).standard_only());
            // The network's text is the write the hub's value cases state: these formats take no
            // option, and write every value, its host bits as given, and refuse none. It is the
            // value's `Display`, which the reader asks of the format of no option alone, as it
            // asks `shown`, but of the cases of a value too.
            let mut shown: WriteEntry<(), $network> = asks!(answers |f, v| $network::to_string(v)
                .parse::<String>()
                .map_err(|e| -> NetworkParserError { match e {} }));
            shown.standard_only = true;
            f.writes.push(shown);
            f.refusals = refusals(
                "NetworkParserError",
                &[(Kind::Syntax, "Syntax"), (Kind::Unwritable, "Unwritable")],
            );
            f.unasked = vec![
                ("BITS", "a figure of the type, which no case asks"),
                ("new", "makes a network of a case's value"),
                ("address", "read by the value's fields"),
                ("prefix_length", "read by the value's fields"),
                (
                    "host_bits_are_zero",
                    "a question of the value no case asks; the port's test second_reading holds it",
                ),
                ("contains", "a question of the value no case asks; the port's test second_reading holds it"),
                (
                    "contains_network",
                    "a question of the value no case asks; the port's test second_reading holds it",
                ),
                ("overlaps", "a question of the value no case asks; the port's test second_reading holds it"),
                ("halves", "a question of the value no case asks; the port's test second_reading holds it"),
            ];
            f.reaches = vec!["PrefixLengthError", "NetworkReason", "UnwritableReason"];
            Box::new(f)
        }
    };
}

cidr!(cidr4, "cidr4", Ipv4Network, Ipv4Addr, 4);
cidr!(cidr6, "cidr6", Ipv6Network, Ipv6Addr, 16);

macro_rules! network_format {
    (
        $fn:ident, $name:literal, $format:ident, $network:ident, $addr:ident, $bits:ident,
        $width:literal
    ) => {
        fn $fn() -> Box<dyn Asks> {
            fn make(options: Option<&Options>) -> Made<$format> {
                known(options, &["min_prefix", "max_prefix", "within", "excluding"]);
                let mut b = $format::builder();
                match integer::<u8>(options, "min_prefix") {
                    Ok(Some(n)) => b = b.min_prefix(n),
                    Ok(None) => {}
                    Err(cause) => return Made::Unstated(cause),
                }
                match integer::<u8>(options, "max_prefix") {
                    Ok(Some(n)) => b = b.max_prefix(n),
                    Ok(None) => {}
                    Err(cause) => return Made::Unstated(cause),
                }
                for (name, within) in [("within", true), ("excluding", false)] {
                    if let Some(list) = texts(options, name) {
                        let mut networks = Vec::new();
                        for t in &list {
                            match $network::parse(t.as_str()) {
                                Ok(n) => networks.push(n),
                                Err(_) => {
                                    return Made::Unstated(Unstated::OfType {
                                        option: name,
                                        why: OTHER_FAMILY,
                                    });
                                }
                            }
                        }
                        b = if within {
                            b.within(&networks)
                        } else {
                            b.excluding(&networks)
                        };
                    }
                }
                made(b.build())
            }
            fn fields(v: &$network) -> Json {
                network_json(&v.address().octets(), v.prefix_length())
            }
            let l = listing(
                &[
                    ("min_prefix", integer_shape as Shape),
                    ("max_prefix", integer_shape),
                    ("within", text_shape),
                    ("excluding", text_shape),
                ],
                &NETWORK,
                &["zero_host_bits", "min_prefix", "max_prefix", "within", "excluding"],
            );
            let mut f = Format::new($name, l, make, network_value!($network, $addr, $width), fields);
            f.options_refusal = "BuildError";
            f.standard = Some(("STANDARD", $format::STANDARD));
            f.rebuilt = Some(|f| {
                let mut b = $format::builder()
                    .min_prefix(f.min_prefix())
                    .max_prefix(f.max_prefix());
                if let Some(n) = f.within() {
                    b = b.within(n);
                }
                if let Some(n) = f.excluding() {
                    b = b.excluding(n);
                }
                b.build().expect("the options of a format make it again")
            });
            f.reads = reads!(fields);
            by_value!(f, alone |bits, length| network_json(&bits.to_be_bytes(), length));
            let write: WriteEntry<$format, $network> = asks!(write | f, v, s | f.write(s, *v));
            f.writes
                .push(asks!(check write, value => |f, v| f.is_writable(*v)));
            let parts: fn(&$network) -> Option<($bits, u8)> =
                |v| Some(($bits::from(v.address()), v.prefix_length()));
            let write: WriteEntry<$format, $network> =
                asks!(parts parts => |f, p, s| f.write_parts(s, p.0, p.1));
            f.writes
                .push(asks!(check write, parts parts => |f, p| f.is_writable_parts(p.0, p.1)));
            let text: WriteText<$format> = asks!(text | f, t, s | f.write_str(s, t));
            f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
            f.refusals = refusals(
                "NetworkParserError",
                &[
                    (Kind::Syntax, "Syntax"),
                    (Kind::Constraint, "Bound"),
                    (Kind::Constraint, "Constraint"),
                    (Kind::Unwritable, "Unwritable"),
                ],
            );
            // The rule in force whatever the options, a variant of its own that the hub names
            // zero_host_bits.
            f.refusals.push(Refusal {
                kind: Kind::Constraint,
                type_name: "NetworkParserError",
                variant: "HostBits",
                names: &["zero_host_bits"],
                stands: true,
            });
            f.unasked = made_members(&[
                "builder",
                "STANDARD",
                "min_prefix",
                "max_prefix",
                "within",
                "excluding",
            ]);
            f.reaches = vec![
                concat!(stringify!($format), "Builder"),
                "BuildError",
                "Sink",
                "NetworkConstraint",
            ];
            Box::new(f)
        }
    };
}

network_format!(
    cidr4_network,
    "cidr4-network",
    Ipv4NetworkFormat,
    Ipv4Network,
    Ipv4Addr,
    u32,
    4
);
network_format!(
    cidr6_network,
    "cidr6-network",
    Ipv6NetworkFormat,
    Ipv6Network,
    Ipv6Addr,
    u128,
    16
);

// The EUIs.

macro_rules! eui_format {
    ($fn:ident, $name:literal, $width:expr, $standard:expr) => {
        fn $fn() -> Box<dyn Asks> {
            fn make(options: Option<&Options>) -> Made<EuiFormat> {
                known(options, &[]);
                made(EuiFormat::builder().width($width).build())
            }
            fn value(v: &Json) -> Result<Vec<u8>, &'static str> {
                unhex(text_of(v)?)
            }
            // The reader's `fn(&V)`, of a value that is `Vec<u8>`.
            #[allow(clippy::ptr_arg)]
            fn fields(v: &Vec<u8>) -> Json {
                json!(hex(v))
            }
            #[allow(clippy::ptr_arg)]
            fn number(v: &Vec<u8>) -> Option<u64> {
                Some(v.iter().fold(0u64, |n, &o| (n << 8) | u64::from(o)))
            }
            let l = listing(
                &[],
                &[("DIGIT", true), ("SEPARATOR", true), ("LENGTH", true)],
                &[],
            );
            let mut f = Format::new($name, l, make, value, fields);
            f.options_refusal = "BuildError";
            f.standard = $standard;
            f.rebuilt = Some(|f| {
                EuiFormat::builder()
                    .width(f.width())
                    .build()
                    .expect("the options of a format make it again")
            });
            f.reads = reads!(fields);
            let octets = |n: &u64| {
                let bytes = n.to_be_bytes();
                let width = if $width == EuiWidth::Eui48 { 6 } else { 8 };
                json!(hex(&bytes[8 - width..]))
            };
            f.reads
                .push(asks!(narrower_str, octets => |f, t| f.read_u64(t)));
            f.reads
                .push(asks!(narrower_octets, octets => |f, t| f.read_u64(t)));
            f.reads
                .push(asks!(quiet_str, octets => |f, t| f.try_read_u64(t)));
            f.reads
                .push(asks!(quiet_octets, octets => |f, t| f.try_read_u64(t)));
            by_value!(f, alone |n| {
                let bytes = u64::to_be_bytes(n);
                let width = if $width == EuiWidth::Eui48 { 6 } else { 8 };
                json!(hex(&bytes[8 - width..]))
            });
            let write: WriteEntry<EuiFormat, Vec<u8>> = asks!(write | f, v, s | f.write(s, v));
            f.writes
                .push(asks!(check write, value => |f, v| f.is_writable(v)));
            let write: WriteEntry<EuiFormat, Vec<u8>> =
                asks!(parts number => |f, p, s| f.write_parts(s, *p));
            f.writes
                .push(asks!(check write, parts number => |f, p| f.is_writable_parts(*p)));
            let text: WriteText<EuiFormat> = asks!(text | f, t, s | f.write_str(s, t));
            f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
            f.refusals = refusals(
                "EuiError",
                &[(Kind::Syntax, "Syntax"), (Kind::Unwritable, "Unwritable")],
            );
            f.unasked = vec![
                ("builder", MADE_BY),
                ("width", MADE_BY),
                ("STANDARD", "the format of EUI-48, which make builds again"),
                ("new", "the format of a width, which make builds again"),
            ];
            f.reaches = vec![
                "EuiFormatBuilder",
                "EuiWidth",
                "EuiReason",
                "BuildError",
                "Sink",
                "UnwritableReason",
            ];
            Box::new(f)
        }
    };
}

eui_format!(
    eui,
    "eui48",
    EuiWidth::Eui48,
    Some(("STANDARD", EuiFormat::STANDARD))
);
eui_format!(eui64, "eui64", EuiWidth::Eui64, None);

// The names.

const NAME_REASONS: [(&str, bool); 15] = [
    ("EMPTY", true),
    ("PERCENT_ENCODED", true),
    ("TRAILING_DOT", true),
    ("EMPTY_LABEL", true),
    ("NOT_AN_A_LABEL", true),
    ("LABEL_CHARACTER", true),
    ("LABEL_HYPHEN", true),
    ("RESERVED_HYPHENS", true),
    ("NOT_NFC", true),
    ("LEADING_COMBINING_MARK", true),
    ("CHARACTER_NOT_PERMITTED", true),
    ("LABEL_TOO_LONG", true),
    ("LAST_LABEL_DIGIT", true),
    ("BIDI_RULE", true),
    ("NAME_TOO_LONG", false),
];

fn name_json(name: &HostName) -> Json {
    json!({"ascii": name.ascii(), "unicode": name.unicode()})
}

/// A name as a value function's parts give it: the text read again by the format of no option,
/// which the parts' flag must agree with.
fn name_parts(text: &str, idn: bool) -> Json {
    match HostName::from_str(text) {
        Ok(name) if name.is_internationalized() == idn => name_json(&name),
        Ok(_) => json!("the value function was handed another flag of IDNA"),
        Err(_) => json!("the value function was handed a text that is no name"),
    }
}

fn name_of(v: &Json) -> Result<HostName, &'static str> {
    let unicode = text_of(v.get("unicode").ok_or("no unicode")?)?;
    let ascii = text_of(v.get("ascii").ok_or("no ascii")?)?;
    let name = HostName::from_str(unicode).map_err(|_| "a name the format of no option refuses")?;
    if name.ascii() != ascii {
        return Err("a name whose two forms are of two names");
    }
    Ok(name)
}

fn host_name() -> Box<dyn Asks> {
    fn make(options: Option<&Options>) -> Made<HostNameFormat> {
        known(options, &["allow_idn"]);
        let mut b = HostNameFormat::builder();
        if let Some(allow) = boolean(options, "allow_idn") {
            b = b.allow_idn(allow);
        }
        made(b.build())
    }
    let l = listing(
        &[("allow_idn", boolean_shape)],
        &NAME_REASONS,
        &["allow_idn"],
    );
    let mut f = Format::new("host-name", l, make, name_of, name_json);
    f.options_refusal = "BuildError";
    f.standard = Some(("STANDARD", HostNameFormat::STANDARD));
    f.rebuilt = Some(|f| {
        HostNameFormat::builder()
            .allow_idn(f.allow_idn())
            .build()
            .expect("the options of a format make it again")
    });
    f.reads = reads!(name_json);
    by_value!(f, text given, |given, idn| name_parts(given, idn));
    f.reads
        .push(asks!(read_str, name_json => |f, t| HostName::from_str(t)).standard_only());
    let write: WriteEntry<HostNameFormat, HostName> = asks!(write | f, v, s | f.write(s, v));
    f.writes
        .push(asks!(check write, value => |f, v| f.is_writable(v)));
    f.writes.push(asks!(shown => |v| v.to_string()));
    let text: WriteText<HostNameFormat> = asks!(text | f, t, s | f.write_str(s, t));
    f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
    f.refusals = refusals(
        "HostNameParserError",
        &[(Kind::Syntax, "Syntax"), (Kind::Constraint, "Constraint")],
    );
    f.unasked = made_members(&["builder", "STANDARD", "allow_idn"]);
    f.reaches = vec![
        "HostNameFormatBuilder",
        "HostName",
        "BuildError",
        "Sink",
        "HostNameReason",
        "HostNameConstraint",
    ];
    Box::new(f)
}

// The hosts.

fn host_json(host: &Host) -> Json {
    match host {
        Host::Name(name) => {
            json!({"ascii": name.ascii(), "kind": "name", "unicode": name.unicode()})
        }
        Host::Ipv4(a) => json!({"kind": "ipv4", "octets": hex(&a.octets())}),
        Host::Ipv6(a) => json!({"kind": "ipv6", "octets": hex(&a.octets())}),
        _ => json!("a host this adapter does not know"),
    }
}

/// A host as a value function's parts give it, with the part of the text a name is handed, and
/// none of an address.
fn host_parts_json(parts: HostParts<'_>) -> (Json, Option<&str>) {
    match parts {
        HostParts::Name { text, idn } => {
            let mut v = name_parts(text, idn);
            if let Some(map) = v.as_object_mut() {
                map.insert("kind".into(), json!("name"));
            }
            (v, Some(text))
        }
        HostParts::Ipv4(bits) => (
            json!({"kind": "ipv4", "octets": hex(&bits.to_be_bytes())}),
            None,
        ),
        HostParts::Ipv6(bits) => (
            json!({"kind": "ipv6", "octets": hex(&bits.to_be_bytes())}),
            None,
        ),
        _ => (json!("parts this adapter does not know"), None),
    }
}

/// What a value function was handed, as the reader is told it: the parts, with the part of the
/// text where there is one.
fn handed_part(parts: Json, part: Option<&str>) -> Json {
    match part {
        Some(text) => handing(parts, text.as_bytes()),
        None => parts,
    }
}

fn host_of(v: &Json) -> Result<Host, &'static str> {
    match v.get("kind").and_then(Json::as_str) {
        Some("name") => Ok(Host::Name(name_of(v)?)),
        Some("ipv4") => {
            let octets: [u8; 4] = unhex(text_of(v.get("octets").ok_or("no octets")?)?)?
                .try_into()
                .map_err(|_| "octets of another width")?;
            Ok(Host::Ipv4(Ipv4Addr::from(octets)))
        }
        Some("ipv6") => {
            let octets: [u8; 16] = unhex(text_of(v.get("octets").ok_or("no octets")?)?)?
                .try_into()
                .map_err(|_| "octets of another width")?;
            Ok(Host::Ipv6(Ipv6Addr::from(octets)))
        }
        _ => Err("no host's kind"),
    }
}

/// The parts of a host as a write by parts takes them, owned.
#[derive(Clone, Debug)]
enum Owned {
    Name(String, bool),
    Ipv4(u32),
    Ipv6(u128),
}

impl Owned {
    fn of(host: &Host) -> Option<Owned> {
        match host {
            Host::Name(name) => Some(Owned::Name(
                name.unicode().to_string(),
                name.is_internationalized(),
            )),
            Host::Ipv4(a) => Some(Owned::Ipv4(u32::from(*a))),
            Host::Ipv6(a) => Some(Owned::Ipv6(u128::from(*a))),
            _ => None,
        }
    }

    fn parts(&self) -> HostParts<'_> {
        match self {
            Owned::Name(text, idn) => HostParts::Name { text, idn: *idn },
            Owned::Ipv4(bits) => HostParts::Ipv4(*bits),
            Owned::Ipv6(bits) => HostParts::Ipv6(*bits),
        }
    }
}

const HOST_REASONS: [(&str, bool); 18] = [
    ("EMPTY", true),
    ("PERCENT_ENCODED", true),
    ("TRAILING_DOT", true),
    ("EMPTY_LABEL", true),
    ("NOT_AN_A_LABEL", true),
    ("LABEL_CHARACTER", true),
    ("LABEL_HYPHEN", true),
    ("RESERVED_HYPHENS", true),
    ("NOT_NFC", true),
    ("LEADING_COMBINING_MARK", true),
    ("CHARACTER_NOT_PERMITTED", true),
    ("LABEL_TOO_LONG", true),
    ("LAST_LABEL_DIGIT", true),
    ("BIDI_RULE", true),
    ("NAME_TOO_LONG", false),
    ("ZONE_IDENTIFIER", true),
    ("NOT_IPV6", true),
    ("NOT_IPV4", true),
];

fn host() -> Box<dyn Asks> {
    fn make(options: Option<&Options>) -> Made<HostFormat> {
        known(options, &[]);
        Made::Format(HostFormat::default())
    }
    let mut l = listing(&[], &HOST_REASONS, &[]);
    l.writes_value = false;
    let mut f = Format::new("host", l, make, host_of, host_json);
    f.options_refusal = "BuildError";
    f.standard = Some(("STANDARD", HostFormat::STANDARD));
    f.reads = reads!(host_json);
    by_value!(
        f,
        part | parts | {
            let (parts, part) = host_parts_json(parts);
            handed_part(parts, part)
        }
    );
    f.reads
        .push(asks!(read_str, host_json => |f, t| Host::from_str(t)).standard_only());
    let write: WriteEntry<HostFormat, Host> = asks!(write | f, v, s | f.write(s, v));
    f.writes
        .push(asks!(check write, value => |f, v| f.is_writable(v)));
    let parts: fn(&Host) -> Option<Owned> = Owned::of;
    let write: WriteEntry<HostFormat, Host> =
        asks!(parts parts => |f, p, s| f.write_parts(s, p.parts()));
    f.writes
        .push(asks!(check write, parts parts => |f, p| f.is_writable_parts(p.parts())));
    f.writes.push(asks!(shown => |v| v.to_string()));
    let text: WriteText<HostFormat> = asks!(text | f, t, s | f.write_str(s, t));
    f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
    f.refusals = refusals("HostError", &[(Kind::Syntax, "Syntax")]);
    f.unasked = vec![("STANDARD", "the format there is, which make gives")];
    f.reaches = vec!["HostParts", "HostReason", "HostName", "Sink"];
    Box::new(f)
}

// A host and port.

const HOST_PORT_REASONS: [(&str, bool); 7] = [
    ("UNCLOSED_IP_LITERAL", true),
    ("AFTER_IP_LITERAL", true),
    ("UNBRACKETED_IPV6", true),
    ("HOST", true),
    ("HOST_TOO_LONG", false),
    ("PORT", true),
    ("PORT_RANGE", true),
];

fn host_port_json(v: &HostPort) -> Json {
    let mut map = Map::new();
    map.insert("host".into(), host_json(v.host()));
    if let Some(port) = v.port() {
        map.insert("port".into(), json!(port));
    }
    Value::Object(map)
}

fn host_port_of(v: &Json) -> Result<HostPort, &'static str> {
    let host = host_of(v.get("host").ok_or("no host")?)?;
    let port = match v.get("port") {
        None => None,
        Some(p) => Some(
            p.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or("a port no u16 holds")?,
        ),
    };
    Ok(HostPort::new(host, port))
}

fn host_port() -> Box<dyn Asks> {
    fn make(options: Option<&Options>) -> Made<HostPortFormat> {
        known(
            options,
            &["allow_idn", "allow_no_port", "min_port", "max_port"],
        );
        let mut b = HostPortFormat::builder();
        if let Some(allow) = boolean(options, "allow_idn") {
            b = b.allow_idn(allow);
        }
        if let Some(allow) = boolean(options, "allow_no_port") {
            b = b.allow_no_port(allow);
        }
        match integer::<u16>(options, "min_port") {
            Ok(Some(n)) => b = b.min_port(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        match integer::<u16>(options, "max_port") {
            Ok(Some(n)) => b = b.max_port(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        made(b.build())
    }
    let l = listing(
        &[
            ("allow_idn", boolean_shape as Shape),
            ("allow_no_port", boolean_shape),
            ("min_port", integer_shape),
            ("max_port", integer_shape),
        ],
        &HOST_PORT_REASONS,
        &["allow_idn", "allow_no_port", "min_port", "max_port"],
    );
    let mut f = Format::new("host-port", l, make, host_port_of, host_port_json);
    f.options_refusal = "BuildError";
    f.standard = Some(("STANDARD", HostPortFormat::STANDARD));
    f.rebuilt = Some(|f| {
        HostPortFormat::builder()
            .allow_idn(f.allow_idn())
            .allow_no_port(f.allow_no_port())
            .min_port(f.min_port())
            .max_port(f.max_port())
            .build()
            .expect("the options of a format make it again")
    });
    f.reads = reads!(host_port_json);
    by_value!(
        f,
        part | parts,
        port | {
            let (host, part) = host_parts_json(parts);
            let mut map = Map::new();
            map.insert("host".into(), host);
            if let Some(port) = port {
                map.insert("port".into(), json!(port));
            }
            handed_part(Value::Object(map), part)
        }
    );
    f.reads
        .push(asks!(read_str, host_port_json => |f, t| HostPort::from_str(t)).standard_only());
    let write: WriteEntry<HostPortFormat, HostPort> = asks!(write | f, v, s | f.write(s, v));
    f.writes
        .push(asks!(check write, value => |f, v| f.is_writable(v)));
    type Parts = (Owned, Option<u16>);
    let parts: fn(&HostPort) -> Option<Parts> = |v| Some((Owned::of(v.host())?, v.port()));
    let write: WriteEntry<HostPortFormat, HostPort> =
        asks!(parts parts => |f, p, s| f.write_parts(s, p.0.parts(), p.1));
    f.writes
        .push(asks!(check write, parts parts => |f, p| f.is_writable_parts(p.0.parts(), p.1)));
    f.writes.push(asks!(shown => |v| v.to_string()));
    let text: WriteText<HostPortFormat> = asks!(text | f, t, s | f.write_str(s, t));
    f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
    f.refusals = refusals(
        "HostPortParserError",
        &[
            (Kind::Syntax, "Syntax"),
            (Kind::Constraint, "Constraint"),
            (Kind::Constraint, "Bound"),
        ],
    );
    f.unasked = made_members(&[
        "builder",
        "STANDARD",
        "allow_idn",
        "allow_no_port",
        "min_port",
        "max_port",
    ]);
    f.reaches = vec![
        "HostPortFormatBuilder",
        "HostPort",
        "Host",
        "HostParts",
        "BuildError",
        "Sink",
        "HostPortReason",
        "HostPortConstraint",
    ];
    Box::new(f)
}

// A mailbox.

const MAILBOX_REASONS: [(&str, bool); 9] = [
    ("MISSING_AT", true),
    ("SECOND_AT", true),
    ("EMPTY_LOCAL_PART", true),
    ("EMPTY_DOMAIN", true),
    ("EMPTY_ATOM", true),
    ("CHARACTER", true),
    ("LOCAL_PART_TOO_LONG", false),
    ("DOMAIN", true),
    ("DOMAIN_TOO_LONG", false),
];

fn mailbox_json(v: &Mailbox) -> Json {
    json!({"domain": v.domain(), "local_part": v.local_part()})
}

fn mailbox() -> Box<dyn Asks> {
    fn make(options: Option<&Options>) -> Made<MailboxFormat> {
        known(
            options,
            &[
                "min_length",
                "max_length",
                "allow_dot_atom_domain",
                "allow_internationalized",
            ],
        );
        let mut b = MailboxFormat::builder();
        match integer::<u64>(options, "min_length") {
            Ok(Some(n)) => b = b.min_length(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        match integer::<u64>(options, "max_length") {
            Ok(Some(n)) => b = b.max_length(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        if let Some(allow) = boolean(options, "allow_dot_atom_domain") {
            b = b.allow_dot_atom_domain(allow);
        }
        if let Some(allow) = boolean(options, "allow_internationalized") {
            b = b.allow_internationalized(allow);
        }
        made(b.build())
    }
    let mut l = listing(
        &[
            ("min_length", integer_shape as Shape),
            ("max_length", integer_shape),
            ("allow_dot_atom_domain", boolean_shape),
            ("allow_internationalized", boolean_shape),
        ],
        &MAILBOX_REASONS,
        &["min_length", "max_length"],
    );
    l.writes = false;
    l.writes_value = false;
    l.writes_by_text = true;
    l.text_constraints = vec!["min_length", "max_length"];
    l.defaults = vec!["max_length"];
    let mut f = Format::new(
        "mailbox",
        l,
        make,
        |v| {
            MailboxFormat::STANDARD
                .read(text_of(v)?)
                .map_err(|_| NO_OPTION_REFUSES)
        },
        mailbox_json,
    );
    f.options_refusal = "BuildError";
    f.standard = Some(("STANDARD", MailboxFormat::STANDARD));
    f.rebuilt = Some(|f| {
        let mut b = MailboxFormat::builder()
            .allow_dot_atom_domain(f.allow_dot_atom_domain())
            .allow_internationalized(f.allow_internationalized());
        if f.allow_dot_atom_domain() {
            b = b.min_length(f.min_length()).max_length(f.max_length());
        }
        b.build().expect("the options of a format make it again")
    });
    f.reads = reads!(mailbox_json);
    by_value!(f, text given, |given, at| if given.is_char_boundary(at) {
        json!({"domain": &given[at + 1..], "local_part": &given[..at]})
    } else {
        json!("an index of the at sign inside a character")
    });
    f.reads
        .push(asks!(read_str, mailbox_json => |f, t| Mailbox::from_str(t)).standard_only());
    let write: WriteEntry<MailboxFormat, Mailbox> = asks!(write | f, v, s | f.write(s, v));
    f.writes
        .push(asks!(check write, value => |f, v| f.is_writable(v)));
    f.writes.push(asks!(shown => |v| v.to_string()));
    let text: WriteText<MailboxFormat> = asks!(text | f, t, s | f.write_str(s, t));
    f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
    f.refusals = refusals(
        "MailboxParserError",
        &[(Kind::Syntax, "Syntax"), (Kind::Constraint, "Length")],
    );
    f.unasked = made_members(&[
        "builder",
        "STANDARD",
        "allow_dot_atom_domain",
        "allow_internationalized",
        "min_length",
        "max_length",
    ]);
    f.reaches = vec![
        "MailboxFormatBuilder",
        "Mailbox",
        "BuildError",
        "Sink",
        "MailboxReason",
        "MailboxConstraint",
    ];
    Box::new(f)
}

// The references.

const REFERENCE_REASONS: [(&str, bool); 11] = [
    ("NON_ASCII", true),
    ("CHARACTER", true),
    ("PERCENT_ENCODING", true),
    ("PRIVATE_USE", true),
    ("NOT_UCSCHAR", true),
    ("UNCLOSED_IP_LITERAL", true),
    ("AFTER_IP_LITERAL", true),
    ("IPV6_ADDRESS", true),
    ("IP_FUTURE", true),
    ("PORT", true),
    ("COLON_IN_FIRST_SEGMENT", true),
];

fn host_kind(kind: HostKind) -> &'static str {
    match kind {
        HostKind::RegName => "reg-name",
        HostKind::Ipv4 => "ipv4",
        HostKind::Ipv6 => "ipv6",
        HostKind::IpFuture => "ip-future",
        _ => "a kind this adapter does not know",
    }
}

fn iri_json(v: &Iri) -> Json {
    let mut map = Map::new();
    let mut put = |name: &str, part: Option<&str>| {
        if let Some(part) = part {
            map.insert(name.into(), json!(part));
        }
    };
    put("scheme", v.scheme());
    put("userinfo", v.userinfo());
    put("host", v.host());
    put("host_kind", v.host_kind().map(host_kind));
    put("port", v.port());
    put("path", Some(v.path()));
    put("query", v.query());
    put("fragment", v.fragment());
    map.insert("relative".into(), json!(v.is_relative()));
    Value::Object(map)
}

/// A reference as a value function's parts give it: each component sliced from the text given.
fn iri_parts_json(given: &str, parts: IriParts) -> Json {
    let mut map = Map::new();
    let part = |range: Option<std::ops::Range<usize>>| range.and_then(|r| given.get(r));
    for (name, value) in [
        ("scheme", part(parts.scheme())),
        ("userinfo", part(parts.userinfo())),
        ("host", part(parts.host())),
        ("host_kind", parts.host_kind().map(host_kind)),
        ("port", part(parts.port())),
        ("path", given.get(parts.path())),
        ("query", part(parts.query())),
        ("fragment", part(parts.fragment())),
    ] {
        if let Some(value) = value {
            map.insert(name.into(), json!(value));
        }
    }
    map.insert("relative".into(), json!(parts.scheme().is_none()));
    Value::Object(map)
}

/// Where a reference's scheme ends, at its `:`, which a refusal of an option carries: of a case
/// refused for `allow_relative`, `schemes` or `allow_fragment`, and of none other.
fn scheme_end_of(case: &Case) -> BTreeMap<String, Json> {
    let options = ["allow_relative", "schemes", "allow_fragment"];
    let mut out = BTreeMap::new();
    if !case
        .refused_str("constraint")
        .is_some_and(|c| options.contains(&c))
    {
        return out;
    }
    let t: &[u8] = match (case.input_str(), &case.octets) {
        (Some(text), _) => text.as_bytes(),
        (None, Some(octets)) => octets,
        _ => return out,
    };
    let hier_end = t
        .iter()
        .position(|&c| c == b'?' || c == b'#')
        .unwrap_or(t.len());
    let mut end = None;
    if hier_end > 0 && t[0].is_ascii_alphabetic() {
        let mut i = 1;
        while i < hier_end && (t[i].is_ascii_alphanumeric() || matches!(t[i], b'+' | b'-' | b'.')) {
            i += 1;
        }
        if i < hier_end && t[i] == b':' {
            end = Some(i);
        }
    }
    out.insert("scheme_end".into(), json!(end));
    out
}

fn reference(name: &'static str, grammar: IriGrammar) -> Box<dyn Asks> {
    fn make_with(options: Option<&Options>, grammar: IriGrammar) -> Made<IriFormat> {
        known(
            options,
            &[
                "min_length",
                "max_length",
                "allow_relative",
                "schemes",
                "allow_fragment",
            ],
        );
        let mut b = IriFormat::builder().grammar(grammar);
        match integer::<u64>(options, "min_length") {
            Ok(Some(n)) => b = b.min_length(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        match integer::<u64>(options, "max_length") {
            Ok(Some(n)) => b = b.max_length(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        if let Some(allow) = boolean(options, "allow_relative") {
            b = b.allow_relative(allow);
        }
        if let Some(schemes) = texts(options, "schemes") {
            let schemes: Vec<&str> = schemes.iter().map(String::as_str).collect();
            b = b.schemes(&schemes);
        }
        if let Some(allow) = boolean(options, "allow_fragment") {
            b = b.allow_fragment(allow);
        }
        made(b.build())
    }
    let mut l = listing(
        &[
            ("min_length", integer_shape as Shape),
            ("max_length", integer_shape),
            ("allow_relative", boolean_shape),
            ("schemes", text_shape),
            ("allow_fragment", boolean_shape),
        ],
        &REFERENCE_REASONS,
        &[
            "min_length",
            "max_length",
            "allow_relative",
            "schemes",
            "allow_fragment",
        ],
    );
    l.writes = false;
    l.writes_value = false;
    l.writes_by_text = true;
    l.text_constraints = vec!["min_length", "max_length"];
    l.defaults = vec!["max_length"];
    let make: fn(Option<&Options>) -> Made<IriFormat> = if grammar == IriGrammar::Uri {
        |o| make_with(o, IriGrammar::Uri)
    } else {
        |o| make_with(o, IriGrammar::Iri)
    };
    let value: fn(&Json) -> Result<Iri, &'static str> = if grammar == IriGrammar::Uri {
        |v| {
            IriFormat::new(IriGrammar::Uri)
                .read(text_of(v)?)
                .map_err(|_| NO_OPTION_REFUSES)
        }
    } else {
        |v| {
            IriFormat::STANDARD
                .read(text_of(v)?)
                .map_err(|_| NO_OPTION_REFUSES)
        }
    };
    let mut f = Format::new(name, l, make, value, iri_json);
    f.options_refusal = "BuildError";
    f.standard = Some(if grammar == IriGrammar::Iri {
        ("STANDARD", IriFormat::STANDARD)
    } else {
        ("new", IriFormat::new(IriGrammar::Uri))
    });
    f.rebuilt = Some(|f| {
        let mut b = IriFormat::builder()
            .grammar(f.grammar())
            .min_length(f.min_length())
            .max_length(f.max_length())
            .allow_relative(f.allow_relative())
            .allow_fragment(f.allow_fragment());
        if let Some(schemes) = f.schemes() {
            let schemes: Vec<&str> = schemes.iter().map(|s| &**s).collect();
            b = b.schemes(&schemes);
        }
        b.build().expect("the options of a format make it again")
    });
    f.reads = reads!(iri_json);
    by_value!(f, text given, |given, parts| iri_parts_json(given, parts));
    let write: WriteEntry<IriFormat, Iri> = asks!(write | f, v, s | f.write(s, v));
    f.writes
        .push(asks!(check write, value => |f, v| f.is_writable(v)));
    f.writes.push(asks!(shown => |v| v.to_string()));
    let text: WriteText<IriFormat> = asks!(text | f, t, s | f.write_str(s, t));
    f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
    f.value_figures = Some(scheme_end_of);
    f.refusals = refusals(
        "IriParserError",
        &[
            (Kind::Syntax, "Syntax"),
            (Kind::Constraint, "Length"),
            (Kind::Constraint, "Constraint"),
        ],
    );
    f.unasked = made_members(&[
        "builder",
        "STANDARD",
        "grammar",
        "min_length",
        "max_length",
        "allow_relative",
        "schemes",
        "allow_fragment",
    ]);
    f.unasked.push((
        "new",
        "the format of no option of a grammar, which the run asks of each case of none of \
         uri-reference as its standard, as STANDARD is iri-reference's",
    ));
    f.reaches = vec![
        "IriFormatBuilder",
        "Iri",
        "IriGrammar",
        "IriParts",
        "HostKind",
        "BuildError",
        "Sink",
        "IriReason",
        "IriConstraint",
    ];
    Box::new(f)
}

// A URI Template, and its expansion.

const TEMPLATE_REASONS: [(&str, bool); 7] = [
    ("LITERAL", true),
    ("NOT_UCSCHAR", true),
    ("PERCENT_ENCODING", true),
    ("UNCLOSED_EXPRESSION", true),
    ("RESERVED_OPERATOR", true),
    ("VARIABLE_NAME", true),
    ("MODIFIER", true),
];

fn template_json(v: &UriTemplate) -> Json {
    let variables: Vec<&str> = v.variables().collect();
    json!({"level": v.level(), "variables": variables})
}

/// Why a case's text gives no value, where the value of a text is the read of the format of no
/// option. A wider format would read more, but the reader then asks `to_string`, which no option
/// bounds, of a case of no option that the format refuses, and it cannot refuse.
const NO_OPTION_REFUSES: &str = "a text that the format of no option refuses, whose value is the \
                                 read of that format";

/// The format that reads any template a case gives, for the parts of a value function.
fn widest_template() -> UriTemplateFormat {
    UriTemplateFormat::builder()
        .max_length(65_536)
        .build()
        .expect("a format of the greatest length")
}

fn template() -> Box<dyn Asks> {
    fn make(options: Option<&Options>) -> Made<UriTemplateFormat> {
        known(options, &["min_length", "max_length", "max_level"]);
        let mut b = UriTemplateFormat::builder();
        match integer::<u64>(options, "min_length") {
            Ok(Some(n)) => b = b.min_length(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        match integer::<u64>(options, "max_length") {
            Ok(Some(n)) => b = b.max_length(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        match integer::<u8>(options, "max_level") {
            Ok(Some(n)) => b = b.max_level(n),
            Ok(None) => {}
            Err(cause) => return Made::Unstated(cause),
        }
        made(b.build())
    }
    let mut l = listing(
        &[
            ("min_length", integer_shape as Shape),
            ("max_length", integer_shape),
            ("max_level", integer_shape),
        ],
        &TEMPLATE_REASONS,
        &["min_length", "max_length", "max_level"],
    );
    l.writes = false;
    l.writes_value = false;
    l.writes_by_text = true;
    l.text_constraints = vec!["min_length", "max_length"];
    l.defaults = vec!["max_length"];
    let mut f = Format::new(
        "uri-template",
        l,
        make,
        |v| {
            UriTemplateFormat::STANDARD
                .read(text_of(v)?)
                .map_err(|_| NO_OPTION_REFUSES)
        },
        template_json,
    );
    f.options_refusal = "BuildError";
    f.standard = Some(("STANDARD", UriTemplateFormat::STANDARD));
    f.rebuilt = Some(|f| {
        UriTemplateFormat::builder()
            .min_length(f.min_length())
            .max_length(f.max_length())
            .max_level(f.max_level())
            .build()
            .expect("the options of a format make it again")
    });
    f.reads = reads!(template_json);
    // The parts are the text and its level: the variables are read again of the text.
    by_value!(f, text given, |given, level| match widest_template().read(given) {
        Ok(read) if read.level() == level => template_json(&read),
        Ok(_) => json!("the value function was handed another level"),
        Err(_) => json!("the value function was handed a text that is no template"),
    });
    let write: WriteEntry<UriTemplateFormat, UriTemplate> = asks!(write | f, v, s | f.write(s, v));
    f.writes
        .push(asks!(check write, value => |f, v| f.is_writable(v)));
    f.writes.push(asks!(shown => |v| v.to_string()));
    let text: WriteText<UriTemplateFormat> = asks!(text | f, t, s | f.write_str(s, t));
    f.write_text = Some(asks!(check text, text => |f, t| f.is_writable_str(t)));
    f.refusals = refusals(
        "UriTemplateParserError",
        &[
            (Kind::Syntax, "Syntax"),
            (Kind::Constraint, "Length"),
            (Kind::Constraint, "Bound"),
        ],
    );
    f.unasked = made_members(&[
        "builder",
        "STANDARD",
        "min_length",
        "max_length",
        "max_level",
    ]);
    f.reaches = vec![
        "UriTemplateFormatBuilder",
        "UriTemplate",
        "Variables",
        "BuildError",
        "Sink",
        "UriTemplateReason",
        "UriTemplateConstraint",
    ];
    Box::new(f)
}

/// An expansion's value: its template, read by the format of no option, and its variables.
#[derive(Debug)]
struct Expansion {
    template: UriTemplate,
    text: String,
    variables: BTreeMap<String, ltr8_internet::Value>,
}

fn variable(v: &Json) -> Result<Option<ltr8_internet::Value>, &'static str> {
    match v {
        Value::String(t) => Ok(Some(ltr8_internet::Value::String(t.clone()))),
        Value::Array(items) if items.is_empty() => Ok(None),
        Value::Array(items) if items.iter().all(Json::is_array) => {
            let mut pairs = Vec::new();
            for pair in items {
                match pair.as_array().map(Vec::as_slice) {
                    Some([name, value]) => {
                        pairs.push((text_of(name)?.to_string(), text_of(value)?.to_string()))
                    }
                    _ => return Err("a pair of a map that is not two texts"),
                }
            }
            Ok(Some(ltr8_internet::Value::Map(pairs)))
        }
        Value::Array(items) => Ok(Some(ltr8_internet::Value::List(
            items
                .iter()
                .map(|t| text_of(t).map(str::to_string))
                .collect::<Result<_, _>>()?,
        ))),
        _ => Err("a variable that is no text, list or map"),
    }
}

fn expansion_of(v: &Json) -> Result<Expansion, &'static str> {
    let text = text_of(v.get("template").ok_or("no template")?)?;
    let template = UriTemplateFormat::STANDARD
        .read(text)
        .map_err(|_| "a template the format of no option refuses")?;
    let mut variables = BTreeMap::new();
    for (name, value) in v
        .get("variables")
        .and_then(Json::as_object)
        .ok_or("no variables")?
    {
        if let Some(value) = variable(value)? {
            variables.insert(name.clone(), value);
        }
    }
    Ok(Expansion {
        template,
        text: text.to_string(),
        variables,
    })
}

fn expansion_json(v: &Expansion) -> Json {
    json!({"template": v.text, "variables": format!("{:?}", v.variables)})
}

fn expansion() -> Box<dyn Asks> {
    // The expansion takes no option, and is a function of the template, which the value holds:
    // its format is none, and the template's type is the receiver of its call.
    fn make(options: Option<&Options>) -> Made<()> {
        known(options, &[]);
        Made::Format(())
    }
    let mut l = listing(&[], &[], &[]);
    l.writes = false;
    l.reads_text = false;
    l.writer_reasons = vec!["PREFIX_OF_COMPOSITE", "NOT_UNICODE"];
    let mut f = Format::new(
        "uri-template-expansion",
        l,
        make,
        expansion_of,
        expansion_json,
    );
    f.writes.push(asks!(
        answers | f,
        v | UriTemplate::expand(&v.template, |name| v.variables.get(name).cloned())
    ));
    f.receiver = Some(std::any::type_name::<UriTemplate>());
    f.refusals = refusals("ExpansionError", &[(Kind::Unwritable, "Refused")]);
    f.unasked = vec![
        ("level", "read by the template's fields, of uri-template"),
        (
            "variables",
            "read by the template's fields, of uri-template",
        ),
    ];
    f.reaches = vec!["Value", "ExpansionReason", "UriTemplateFormat"];
    Box::new(f)
}

// Punycode.

/// The options of Punycode, which takes none: its read and its write are functions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Codec;

fn punycode() -> Box<dyn Asks> {
    fn make(options: Option<&Options>) -> Made<Codec> {
        known(options, &[]);
        Made::Format(Codec)
    }
    fn value(v: &Json) -> Result<String, &'static str> {
        text_of(v).map(str::to_string)
    }
    fn fields(v: &String) -> Json {
        json!(v)
    }
    let mut l = listing(
        &[],
        &[
            ("TOO_LONG", true),
            ("NOT_BASIC", true),
            ("DIGIT", true),
            ("TRUNCATED", true),
            ("OVERFLOW", true),
            ("CODE_POINT", true),
        ],
        &[],
    );
    l.writer_reasons = vec!["TOO_LONG", "CODE_POINT"];
    l.limits = vec!["TOO_LONG"];
    let mut f = Format::new("punycode", l, make, value, fields);
    f.reads
        .push(asks!(read_str, fields => |f, t| decode_punycode(t)));
    f.reads
        .push(asks!(read_octets, fields => |f, t| decode_punycode(t)));
    f.writes.push(asks!(answers | f, v | encode_punycode(v)));
    f.refusals = refusals(
        "PunycodeError",
        &[(Kind::Syntax, "Syntax"), (Kind::Limit, "Limit")],
    );
    f.writer_limits = vec![("TOO_LONG", "TOO_LONG")];
    f.reaches = vec!["PunycodeReason", "PunycodeLimit"];
    Box::new(f)
}
