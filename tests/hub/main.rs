//! Asks the library every case of the hub's conformance suite.

// A reader's closures name the library's functions by a call: their generic text types are
// inferred from it.
#![allow(clippy::redundant_closure, clippy::type_complexity)]

mod suite;

use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

use ltr8_internet::{
    AddressParserError, EuiError, Host, HostError, HostName, HostNameParser, HostNameParserError,
    HostPort, HostPortParser, HostPortParserError, Ipv4AddressParser, Ipv4Network,
    Ipv4NetworkParser, Ipv6AddressParser, Ipv6Network, Ipv6NetworkParser, Iri, IriParser,
    IriParserError, Mailbox, MailboxParser, MailboxParserError, NetworkParserError, PunycodeError,
    UriTemplate, UriTemplateParser, UriTemplateParserError, decode_punycode, encode_punycode,
    eui48_text, eui64_text, is_eui48, is_eui64, is_ipv4, is_ipv6, parse_eui48, parse_eui64,
    parse_ipv4, parse_ipv6,
};
use serde_json::{Map, Value, json};
use suite::{Answer, Asked, Case};

/// What a read answers, in the suite's terms: the value as the suite states it, and the text that
/// the library writes for it where the format writes.
#[derive(Debug, PartialEq, Clone)]
enum Said {
    Accepted(Value, Option<String>),
    Reason(String, Option<usize>),
    /// A refusal of the limit kind: the limit's name in the suite's terms, and its index.
    Limit(String, Option<usize>),
    Constraint(String),
}

trait Index {
    fn index(self) -> Option<usize>;
}

impl Index for usize {
    fn index(self) -> Option<usize> {
        Some(self)
    }
}

impl Index for Option<usize> {
    fn index(self) -> Option<usize> {
        self
    }
}

trait Refusal {
    fn said(&self) -> Said;
}

macro_rules! refusal {
    ($error:ident, both) => {
        impl Refusal for $error {
            fn said(&self) -> Said {
                match self {
                    $error::Syntax { reason, index, .. } => {
                        Said::Reason(reason.code().into(), (*index).index())
                    }
                    $error::Constraint { constraint, .. } => {
                        Said::Constraint(constraint.name().into())
                    }
                    other => panic!("{other:?} is no refusal of the suite"),
                }
            }
        }
    };
    ($error:ident, syntax_and_limit) => {
        impl Refusal for $error {
            fn said(&self) -> Said {
                match self {
                    $error::Syntax { reason, index, .. } => {
                        Said::Reason(reason.code().into(), (*index).index())
                    }
                    $error::Limit { limit, index, .. } => {
                        Said::Limit(limit.code().into(), (*index).index())
                    }
                    other => panic!("{other:?} is no refusal of the suite"),
                }
            }
        }
    };
    ($error:ident, syntax) => {
        impl Refusal for $error {
            fn said(&self) -> Said {
                match self {
                    $error::Syntax { reason, index, .. } => {
                        Said::Reason(reason.code().into(), (*index).index())
                    }
                    other => panic!("{other:?} is no refusal of the suite"),
                }
            }
        }
    };
}

refusal!(AddressParserError, both);
refusal!(NetworkParserError, both);
refusal!(EuiError, syntax);
refusal!(HostNameParserError, both);
refusal!(HostError, syntax);
refusal!(HostPortParserError, both);
refusal!(MailboxParserError, both);
refusal!(IriParserError, both);
refusal!(UriTemplateParserError, both);
refusal!(PunycodeError, syntax_and_limit);

fn said<T, E: Refusal>(
    answer: Result<T, E>,
    shape: impl FnOnce(&T) -> (Value, Option<String>),
) -> Said {
    match answer {
        Ok(value) => {
            let (value, written) = shape(&value);
            Said::Accepted(value, written)
        }
        Err(refusal) => refusal.said(),
    }
}

fn hex(octets: &[u8]) -> String {
    use std::fmt::Write;
    octets.iter().fold(String::new(), |mut text, octet| {
        let _ = write!(text, "{octet:02x}");
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("base16"))
        .collect()
}

/// The questions that a case of a format asks, answered by the library.
struct Engine {
    /// The read, through the parser that the case's options make.
    read: Box<dyn Fn(&[u8]) -> Said>,
    /// The read that answers whether.
    valid: Box<dyn Fn(&[u8]) -> bool>,
    /// The judgement of the value that a text reads to, by the options, for the constraint named.
    value: Box<dyn Fn(&[u8], &str) -> Result<(), String>>,
    /// Every other read of the format that takes no option, for a case with none.
    plain: Box<dyn Fn(&[u8], Option<&str>) -> Vec<(&'static str, Said)>>,
    plain_valid: Box<dyn Fn(&[u8]) -> bool>,
    /// Whether the parser made of no option is the parser of the plain reads.
    is_any: bool,
}

enum Made {
    Engine(Engine),
    /// The options make no parser.
    Refused,
    /// An option that its type holds no number for, so that no program can give it.
    Unspeakable,
    /// A network of the other family in an option, which the types make unwritable.
    OtherFamily,
}

enum Stop {
    Unspeakable,
    OtherFamily,
    Fault(String),
}

impl From<String> for Stop {
    fn from(fault: String) -> Self {
        Stop::Fault(fault)
    }
}

type Reading<T> = Result<T, Stop>;

struct Opts<'a>(&'a Map<String, Value>);

impl Opts<'_> {
    fn known(&self, names: &[&str]) -> Result<(), String> {
        match self.0.keys().find(|key| !names.contains(&key.as_str())) {
            Some(key) => Err(format!(
                "has the option {key}, which this reader does not know"
            )),
            None => Ok(()),
        }
    }

    fn boolean(&self, name: &str) -> Result<Option<bool>, String> {
        self.0
            .get(name)
            .map(|value| value.as_bool().ok_or(format!("{name} is no boolean")))
            .transpose()
    }

    fn integer<T: TryFrom<i64>>(&self, name: &str) -> Reading<Option<T>> {
        let Some(value) = self.0.get(name) else {
            return Ok(None);
        };
        let number = value.as_i64().ok_or(format!("{name} is no whole number"))?;
        T::try_from(number).map(Some).map_err(|_| Stop::Unspeakable)
    }

    fn list(&self, name: &str) -> Result<Option<Vec<String>>, String> {
        let Some(value) = self.0.get(name) else {
            return Ok(None);
        };
        let Value::Array(items) = value else {
            return Err(format!("{name} is no list of names"));
        };
        items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or(format!("{name} is no list of names"))
    }
}

macro_rules! networks {
    ($opts:expr, $name:expr, $network:ident, $v6:expr) => {{
        match $opts.list($name)? {
            None => None,
            Some(texts) => {
                let mut made = Vec::new();
                for text in texts {
                    if text.contains(':') != $v6 {
                        return Err(Stop::OtherFamily);
                    }
                    made.push(
                        $network::parse(text.as_str())
                            .map_err(|error| format!("the network {text} is refused: {error:?}"))?,
                    );
                }
                Some(made)
            }
        }
    }};
}

macro_rules! address_engine {
    ($name:ident, $parser:ident, $network:ident, $addr:ident, $parse:ident, $is:ident, $v6:expr) => {
        fn $name(o: &Opts) -> Reading<Made> {
            o.known(&["within", "excluding"])?;
            let mut builder = $parser::builder();
            if let Some(within) = networks!(o, "within", $network, $v6) {
                builder = builder.within(&within);
            }
            if let Some(excluding) = networks!(o, "excluding", $network, $v6) {
                builder = builder.excluding(&excluding);
            }
            let Ok(parser) = builder.build() else {
                return Ok(Made::Refused);
            };
            let parser = Rc::new(parser);
            let shape = |address: &std::net::$addr| {
                (json!(hex(&address.octets())), Some(address.to_string()))
            };
            let (reads, checks, judges) = (parser.clone(), parser.clone(), parser.clone());
            Ok(Made::Engine(Engine {
                read: Box::new(move |t| said(reads.parse(t), shape)),
                valid: Box::new(move |t| checks.is_valid(t)),
                value: Box::new(move |t, name| {
                    let address = $parse(t).map_err(|e| format!("{e:?}"))?;
                    match judges.violation(&address).map(|c| c.name()) {
                        Some(found) if found == name => Ok(()),
                        other => Err(format!(
                            "violation of the value named {other:?}, not {name}"
                        )),
                    }
                }),
                plain: Box::new(move |t, _| vec![("the plain read", said($parse(t), shape))]),
                plain_valid: Box::new(move |t| $is(t)),
                is_any: *parser == $parser::ANY,
            }))
        }
    };
}

address_engine!(
    address4,
    Ipv4AddressParser,
    Ipv4Network,
    Ipv4Addr,
    parse_ipv4,
    is_ipv4,
    false
);
address_engine!(
    address6,
    Ipv6AddressParser,
    Ipv6Network,
    Ipv6Addr,
    parse_ipv6,
    is_ipv6,
    true
);

fn network_value<A: Into<std::net::IpAddr>>(address: A, length: u8) -> Value {
    let octets = match address.into() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };
    json!({ "address": hex(&octets), "prefix_length": length })
}

macro_rules! network_engine {
    ($name:ident, $parser:ident, $network:ident, $v6:expr, $with_options:expr) => {
        fn $name(o: &Opts) -> Reading<Made> {
            let shape = |network: &$network| {
                (
                    network_value(network.address(), network.prefix_length()),
                    Some(network.to_string()),
                )
            };
            let plain = move |t: &[u8], text: Option<&str>| {
                let mut said_by = vec![("the plain read", said($network::parse(t), shape))];
                if let Some(text) = text {
                    said_by.push(("from_str", said(text.parse::<$network>(), shape)));
                }
                said_by
            };
            if !$with_options {
                if !o.0.is_empty() {
                    return Err(Stop::Fault(
                        "is a network read by a parser that has no options".into(),
                    ));
                }
                return Ok(Made::Engine(Engine {
                    read: Box::new(move |t| said($network::parse(t), shape)),
                    valid: Box::new(|t| $network::is_valid(t)),
                    value: Box::new(|_, _| Ok(())),
                    plain: Box::new(plain),
                    plain_valid: Box::new(|t| $network::is_valid(t)),
                    is_any: true,
                }));
            }
            o.known(&["min_prefix", "max_prefix", "within", "excluding"])?;
            let mut builder = $parser::builder();
            if let Some(least) = o.integer::<u8>("min_prefix")? {
                builder = builder.min_prefix(least);
            }
            if let Some(most) = o.integer::<u8>("max_prefix")? {
                builder = builder.max_prefix(most);
            }
            if let Some(within) = networks!(o, "within", $network, $v6) {
                builder = builder.within(&within);
            }
            if let Some(excluding) = networks!(o, "excluding", $network, $v6) {
                builder = builder.excluding(&excluding);
            }
            let Ok(parser) = builder.build() else {
                return Ok(Made::Refused);
            };
            let parser = Rc::new(parser);
            let (reads, checks, judges) = (parser.clone(), parser.clone(), parser.clone());
            Ok(Made::Engine(Engine {
                read: Box::new(move |t| said(reads.parse(t), shape)),
                valid: Box::new(move |t| checks.is_valid(t)),
                value: Box::new(move |t, name| {
                    let network = $network::parse(t).map_err(|e| format!("{e:?}"))?;
                    match judges.violation(&network).map(|c| c.name()) {
                        Some(found) if found == name => Ok(()),
                        other => Err(format!(
                            "violation of the value named {other:?}, not {name}"
                        )),
                    }
                }),
                plain: Box::new(move |t, _| {
                    vec![(
                        "the parser of no option",
                        said($parser::ANY.parse(t), shape),
                    )]
                }),
                plain_valid: Box::new(|t| $parser::ANY.is_valid(t)),
                is_any: *parser == $parser::ANY,
            }))
        }
    };
}

network_engine!(cidr4, Ipv4NetworkParser, Ipv4Network, false, false);
network_engine!(cidr6, Ipv6NetworkParser, Ipv6Network, true, false);
network_engine!(cidr4_network, Ipv4NetworkParser, Ipv4Network, false, true);
network_engine!(cidr6_network, Ipv6NetworkParser, Ipv6Network, true, true);

macro_rules! eui_engine {
    ($name:ident, $parse:ident, $is:ident, $text:ident, $n:expr) => {
        fn $name(o: &Opts) -> Reading<Made> {
            o.known(&[])?;
            let shape = |octets: &[u8; $n]| (json!(hex(octets)), Some($text(octets)));
            Ok(Made::Engine(Engine {
                read: Box::new(move |t| said($parse(t), shape)),
                valid: Box::new(|t| $is(t)),
                value: Box::new(|_, _| Ok(())),
                plain: Box::new(move |t, _| vec![("the plain read", said($parse(t), shape))]),
                plain_valid: Box::new(|t| $is(t)),
                is_any: true,
            }))
        }
    };
}

eui_engine!(eui48, parse_eui48, is_eui48, eui48_text, 6);
eui_engine!(eui64, parse_eui64, is_eui64, eui64_text, 8);

fn name_shape(name: &HostName) -> (Value, Option<String>) {
    (
        json!({ "ascii": name.ascii(), "unicode": name.unicode() }),
        Some(name.unicode().to_owned()),
    )
}

fn host_shape(host: &Host) -> Value {
    match host {
        Host::Name(name) => {
            json!({ "ascii": name.ascii(), "kind": "name", "unicode": name.unicode() })
        }
        Host::Ipv4(address) => json!({ "kind": "ipv4", "octets": hex(&address.octets()) }),
        Host::Ipv6(address) => json!({ "kind": "ipv6", "octets": hex(&address.octets()) }),
        other => panic!("{other:?} is no host of the suite"),
    }
}

fn host_name(o: &Opts) -> Reading<Made> {
    o.known(&["allow_idn"])?;
    let mut builder = HostNameParser::builder();
    if let Some(allow) = o.boolean("allow_idn")? {
        builder = builder.allow_idn(allow);
    }
    let Ok(parser) = builder.build() else {
        return Ok(Made::Refused);
    };
    let parser = Rc::new(parser);
    let (reads, checks, judges) = (parser.clone(), parser.clone(), parser.clone());
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(reads.parse(t), name_shape)),
        valid: Box::new(move |t| checks.is_valid(t)),
        value: Box::new(move |t, name| {
            let value = HostName::parse(t).map_err(|e| format!("{e:?}"))?;
            match judges.violation(&value).map(|c| c.name()) {
                Some(found) if found == name => Ok(()),
                other => Err(format!(
                    "violation of the value named {other:?}, not {name}"
                )),
            }
        }),
        plain: Box::new(|t, text| {
            let mut by = vec![("the plain read", said(HostName::parse(t), name_shape))];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<HostName>(), name_shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| HostName::is_valid(t)),
        is_any: *parser == HostNameParser::ANY,
    }))
}

fn host(o: &Opts) -> Reading<Made> {
    o.known(&[])?;
    let shape = |host: &Host| (host_shape(host), Some(host.to_string()));
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(Host::parse(t), shape)),
        valid: Box::new(|t| Host::is_valid(t)),
        value: Box::new(|_, _| Ok(())),
        plain: Box::new(move |t, text| {
            let mut by = vec![("the plain read", said(Host::parse(t), shape))];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<Host>(), shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| Host::is_valid(t)),
        is_any: true,
    }))
}

fn host_port_shape(host_port: &HostPort) -> (Value, Option<String>) {
    let mut members = Map::new();
    members.insert("host".into(), host_shape(host_port.host()));
    if let Some(port) = host_port.port() {
        members.insert("port".into(), json!(port));
    }
    (Value::Object(members), Some(host_port.to_string()))
}

fn host_port(o: &Opts) -> Reading<Made> {
    o.known(&["allow_idn", "allow_no_port", "min_port", "max_port"])?;
    let mut builder = HostPortParser::builder();
    if let Some(allow) = o.boolean("allow_idn")? {
        builder = builder.allow_idn(allow);
    }
    if let Some(allow) = o.boolean("allow_no_port")? {
        builder = builder.allow_no_port(allow);
    }
    if let Some(port) = o.integer::<u16>("min_port")? {
        builder = builder.min_port(port);
    }
    if let Some(port) = o.integer::<u16>("max_port")? {
        builder = builder.max_port(port);
    }
    let Ok(parser) = builder.build() else {
        return Ok(Made::Refused);
    };
    let (reads, checks, judges) = (parser, parser, parser);
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(reads.parse(t), host_port_shape)),
        valid: Box::new(move |t| checks.is_valid(t)),
        value: Box::new(move |t, name| {
            let value = HostPort::parse(t).map_err(|e| format!("{e:?}"))?;
            match judges.violation(&value).map(|c| c.name()) {
                Some(found) if found == name => Ok(()),
                other => Err(format!(
                    "violation of the value named {other:?}, not {name}"
                )),
            }
        }),
        plain: Box::new(|t, text| {
            let mut by = vec![("the plain read", said(HostPort::parse(t), host_port_shape))];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<HostPort>(), host_port_shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| HostPort::is_valid(t)),
        is_any: parser == HostPortParser::ANY,
    }))
}

fn mailbox_shape(mailbox: &Mailbox) -> (Value, Option<String>) {
    (
        json!({ "domain": mailbox.domain(), "local_part": mailbox.local_part() }),
        None,
    )
}

fn mailbox(o: &Opts) -> Reading<Made> {
    o.known(&[
        "min_length",
        "max_length",
        "allow_dot_atom_domain",
        "allow_internationalized",
    ])?;
    let mut builder = MailboxParser::builder();
    if let Some(octets) = o.integer::<usize>("min_length")? {
        builder = builder.min_length(octets);
    }
    if let Some(octets) = o.integer::<usize>("max_length")? {
        builder = builder.max_length(octets);
    }
    if let Some(allow) = o.boolean("allow_dot_atom_domain")? {
        builder = builder.allow_dot_atom_domain(allow);
    }
    if let Some(allow) = o.boolean("allow_internationalized")? {
        builder = builder.allow_internationalized(allow);
    }
    let Ok(parser) = builder.build() else {
        return Ok(Made::Refused);
    };
    let (reads, checks) = (parser, parser);
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(reads.parse(t), mailbox_shape)),
        valid: Box::new(move |t| checks.is_valid(t)),
        // Its options on the value are none: a mailbox's constraints are on the text.
        value: Box::new(|_, _| Ok(())),
        plain: Box::new(|t, text| {
            let mut by = vec![("the plain read", said(Mailbox::parse(t), mailbox_shape))];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<Mailbox>(), mailbox_shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| Mailbox::is_valid(t)),
        is_any: parser == MailboxParser::ANY,
    }))
}

fn iri_shape(iri: &Iri) -> (Value, Option<String>) {
    let mut members = Map::new();
    let mut put = |name: &str, value: Option<&str>| {
        if let Some(value) = value {
            members.insert(name.into(), json!(value));
        }
    };
    put("scheme", iri.scheme());
    put("userinfo", iri.userinfo());
    put("host", iri.host());
    put(
        "host_kind",
        iri.host_kind().map(|kind| match kind {
            ltr8_internet::HostKind::RegName => "reg-name",
            ltr8_internet::HostKind::Ipv4 => "ipv4",
            ltr8_internet::HostKind::Ipv6 => "ipv6",
            ltr8_internet::HostKind::IpFuture => "ip-future",
            other => panic!("{other:?} is no host kind of the suite"),
        }),
    );
    put("port", iri.port());
    put("path", Some(iri.path()));
    put("query", iri.query());
    put("fragment", iri.fragment());
    members.insert("relative".into(), json!(iri.is_relative()));
    (Value::Object(members), None)
}

fn reference(o: &Opts, grammar_iri: bool) -> Reading<Made> {
    o.known(&[
        "min_length",
        "max_length",
        "allow_relative",
        "schemes",
        "allow_fragment",
    ])?;
    let begin = || {
        if grammar_iri {
            IriParser::iri_builder()
        } else {
            IriParser::uri_builder()
        }
    };
    let mut builder = begin();
    let mut lengths = begin();
    if let Some(octets) = o.integer::<usize>("min_length")? {
        builder = builder.min_length(octets);
        lengths = lengths.min_length(octets);
    }
    if let Some(octets) = o.integer::<usize>("max_length")? {
        builder = builder.max_length(octets);
        lengths = lengths.max_length(octets);
    }
    if let Some(allow) = o.boolean("allow_relative")? {
        builder = builder.allow_relative(allow);
    }
    if let Some(schemes) = o.list("schemes")? {
        let schemes: Vec<&str> = schemes.iter().map(String::as_str).collect();
        builder = builder.schemes(&schemes);
    }
    if let Some(allow) = o.boolean("allow_fragment")? {
        builder = builder.allow_fragment(allow);
    }
    let Ok(parser) = builder.build() else {
        return Ok(Made::Refused);
    };
    let lengths = lengths.build().map_err(|e| e.to_string())?;
    let parser = Rc::new(parser);
    let (reads, checks, judges) = (parser.clone(), parser.clone(), parser.clone());
    let any = if grammar_iri {
        IriParser::IRI
    } else {
        IriParser::URI
    };
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(reads.parse(t), iri_shape)),
        valid: Box::new(move |t| checks.is_valid(t)),
        value: Box::new(move |t, name| {
            if matches!(name, "min_length" | "max_length") {
                return Ok(());
            }
            let value = lengths.parse(t).map_err(|e| format!("{e:?}"))?;
            match judges.violation(&value).map(|c| c.name()) {
                Some(found) if found == name => Ok(()),
                other => Err(format!(
                    "violation of the value named {other:?}, not {name}"
                )),
            }
        }),
        plain: Box::new(move |t, _| {
            let plain = if grammar_iri {
                Iri::parse_iri(t)
            } else {
                Iri::parse_uri(t)
            };
            vec![("the plain read", said(plain, iri_shape))]
        }),
        plain_valid: Box::new(move |t| {
            if grammar_iri {
                Iri::is_iri(t)
            } else {
                Iri::is_uri(t)
            }
        }),
        is_any: *parser == any,
    }))
}

fn template_shape(template: &UriTemplate) -> (Value, Option<String>) {
    let variables: Vec<&str> = template.variables().collect();
    (
        json!({ "level": template.level(), "variables": variables }),
        None,
    )
}

fn template(o: &Opts) -> Reading<Made> {
    o.known(&["min_length", "max_length", "max_level"])?;
    let mut builder = UriTemplateParser::builder();
    let mut lengths = UriTemplateParser::builder();
    if let Some(octets) = o.integer::<usize>("min_length")? {
        builder = builder.min_length(octets);
        lengths = lengths.min_length(octets);
    }
    if let Some(octets) = o.integer::<usize>("max_length")? {
        builder = builder.max_length(octets);
        lengths = lengths.max_length(octets);
    }
    if let Some(level) = o.integer::<u8>("max_level")? {
        builder = builder.max_level(level);
    }
    let Ok(parser) = builder.build() else {
        return Ok(Made::Refused);
    };
    let lengths = lengths.build().map_err(|e| e.to_string())?;
    let (reads, checks, judges) = (parser, parser, parser);
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(reads.parse(t), template_shape)),
        valid: Box::new(move |t| checks.is_valid(t)),
        value: Box::new(move |t, name| {
            if matches!(name, "min_length" | "max_length") {
                return Ok(());
            }
            let value = lengths.parse(t).map_err(|e| format!("{e:?}"))?;
            match judges.violation(&value).map(|c| c.name()) {
                Some(found) if found == name => Ok(()),
                other => Err(format!(
                    "violation of the value named {other:?}, not {name}"
                )),
            }
        }),
        plain: Box::new(|t, _| {
            vec![(
                "the plain read",
                said(UriTemplate::parse(t), template_shape),
            )]
        }),
        plain_valid: Box::new(|t| UriTemplate::is_valid(t)),
        is_any: parser == UriTemplateParser::ANY,
    }))
}

fn punycode(o: &Opts) -> Reading<Made> {
    o.known(&[])?;
    // A text decoded that is too long to be written again is no case of the suite.
    let shape = |text: &String| (json!(text), encode_punycode(text).ok());
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| said(decode_punycode(t), shape)),
        valid: Box::new(|t| decode_punycode(t).is_ok()),
        value: Box::new(|_, _| Ok(())),
        plain: Box::new(move |t, _| vec![("the plain read", said(decode_punycode(t), shape))]),
        plain_valid: Box::new(|t| decode_punycode(t).is_ok()),
        is_any: true,
    }))
}

fn engine(case: &Case) -> Reading<Made> {
    let o = Opts(&case.options);
    match case.format.as_str() {
        "ipv4" => address4(&o),
        "ipv6" => address6(&o),
        "cidr4" => cidr4(&o),
        "cidr6" => cidr6(&o),
        "cidr4-network" => cidr4_network(&o),
        "cidr6-network" => cidr6_network(&o),
        "eui48" => eui48(&o),
        "eui64" => eui64(&o),
        "host-name" => host_name(&o),
        "host" => host(&o),
        "host-port" => host_port(&o),
        "mailbox" => mailbox(&o),
        "uri-reference" => reference(&o, false),
        "iri-reference" => reference(&o, true),
        "uri-template" => template(&o),
        "punycode" => punycode(&o),
        other => Err(Stop::Fault(format!(
            "is of the format {other}, which this reader does not read"
        ))),
    }
}

/// The writer's answer for a value: the text, or the reason that it refuses for.
fn write(format: &str, value: &Value) -> Result<Result<String, String>, String> {
    let text = |value: &Value| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or(format!("{value} is no text"))
    };
    let number = |value: &Value, name: &str| {
        value
            .get(name)
            .and_then(Value::as_u64)
            .ok_or(format!("{value} states no {name}"))
    };
    Ok(Ok(match format {
        "ipv4" => {
            let octets: [u8; 4] = unhex(&text(value)?).try_into().map_err(|_| "no 4 octets")?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        "ipv6" => {
            let octets: [u8; 16] = unhex(&text(value)?)
                .try_into()
                .map_err(|_| "no 16 octets")?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        "cidr4" => {
            let octets: [u8; 4] = unhex(&text(&value["address"])?)
                .try_into()
                .map_err(|_| "no 4")?;
            Ipv4Network::new(octets.into(), number(value, "prefix_length")? as u8)
                .map_err(|e| format!("{e:?}"))?
                .to_string()
        }
        "cidr6" => {
            let octets: [u8; 16] = unhex(&text(&value["address"])?)
                .try_into()
                .map_err(|_| "no 16")?;
            Ipv6Network::new(octets.into(), number(value, "prefix_length")? as u8)
                .map_err(|e| format!("{e:?}"))?
                .to_string()
        }
        "eui48" => {
            let octets: [u8; 6] = unhex(&text(value)?).try_into().map_err(|_| "no 6 octets")?;
            eui48_text(&octets)
        }
        "eui64" => {
            let octets: [u8; 8] = unhex(&text(value)?).try_into().map_err(|_| "no 8 octets")?;
            eui64_text(&octets)
        }
        "punycode" => match encode_punycode(&text(value)?) {
            Ok(written) => written,
            Err(PunycodeError::Syntax { reason, index, .. }) => {
                if index.is_some() {
                    return Err(format!("the writer's refusal has the index {index:?}"));
                }
                return Ok(Err(reason.code().into()));
            }
            Err(PunycodeError::Limit { limit, index, .. }) => {
                if index.is_some() {
                    return Err(format!("the writer's refusal has the index {index:?}"));
                }
                return Ok(Err(limit.code().into()));
            }
            Err(other) => panic!("{other:?} is no refusal of the suite"),
        },
        "uri-template-expansion" => return expansion(value),
        other => return Err(format!("is a value of {other}, which no writer writes")),
    }))
}

fn variable(value: &Value) -> Result<ltr8_internet::Value, String> {
    let text = |value: &Value| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or(format!("{value} is no text"))
    };
    match value {
        Value::String(text) => Ok(ltr8_internet::Value::String(text.clone())),
        Value::Array(items) if items.iter().all(Value::is_array) && !items.is_empty() => {
            let mut pairs = Vec::new();
            for pair in items {
                match pair.as_array().map(Vec::as_slice) {
                    Some([name, value]) => pairs.push((text(name)?, text(value)?)),
                    _ => return Err(format!("{pair} is no pair")),
                }
            }
            Ok(ltr8_internet::Value::Map(pairs))
        }
        Value::Array(items) => Ok(ltr8_internet::Value::List(
            items.iter().map(text).collect::<Result<_, _>>()?,
        )),
        other => Err(format!("{other} is no variable")),
    }
}

fn expansion(value: &Value) -> Result<Result<String, String>, String> {
    let template = value["template"].as_str().ok_or("states no template")?;
    let Some(Value::Object(stated)) = value.get("variables") else {
        return Err("states no variables".into());
    };
    let mut variables = BTreeMap::new();
    for (name, value) in stated {
        variables.insert(name.clone(), variable(value)?);
    }
    let template =
        UriTemplate::parse(template).map_err(|e| format!("the template is refused: {e:?}"))?;
    match template.expand(|name| variables.get(name).cloned()) {
        Ok(text) => Ok(Ok(text)),
        Err(ltr8_internet::ExpansionError::Refused { reason, .. }) => Ok(Err(reason.code().into())),
        Err(other) => panic!("{other:?} is no refusal of the suite"),
    }
}

#[derive(Debug)]
enum Asking {
    Asked,
    Unspeakable,
    OtherFamily,
}

/// The suite counts code points, and the library counts the bytes of a text.
fn byte_index(text: Option<&str>, octets: &[u8], index: usize) -> Result<usize, String> {
    match text {
        Some(text) => {
            if index > text.chars().count() {
                return Err(format!(
                    "states the index {index}, past the end of its text"
                ));
            }
            Ok(text.chars().take(index).map(char::len_utf8).sum())
        }
        None if index > octets.len() => Err(format!(
            "states the index {index}, past the end of its octets"
        )),
        None => Ok(index),
    }
}

fn judge(case: &Case) -> Result<Asking, String> {
    if case.format == "uri-template-expansion" || matches!(case.asked, Asked::Value(_)) {
        return judge_value(case);
    }
    let made = match engine(case) {
        Ok(made) => made,
        Err(Stop::Unspeakable) => Made::Unspeakable,
        Err(Stop::OtherFamily) => Made::OtherFamily,
        Err(Stop::Fault(fault)) => return Err(fault),
    };
    let engine = match (made, &case.answer) {
        (Made::Engine(_), Answer::Options) => return Err("the options are not refused".into()),
        (Made::Engine(engine), _) => engine,
        (Made::Refused, Answer::Options) => return Ok(Asking::Asked),
        (Made::Unspeakable, Answer::Options) => return Ok(Asking::Unspeakable),
        (Made::OtherFamily, _) => return Ok(Asking::OtherFamily),
        _ => return Err("the options are refused".into()),
    };
    let (text, units): (Vec<u8>, Option<&str>) = match &case.asked {
        Asked::Text(text) => (text.as_bytes().to_vec(), Some(text)),
        Asked::Octets(octets) => (octets.clone(), None),
        _ => return Err("asks nothing".into()),
    };
    let expected = match &case.answer {
        Answer::Accepted(value, written) => Said::Accepted(value.clone(), written.clone()),
        // A case refused for a listed limit passes only if the refusal is of the limit kind.
        Answer::Reason(reason, index) => {
            let index = index
                .map(|index| byte_index(units, &text, index))
                .transpose()?;
            if limits().contains(reason.as_str()) {
                Said::Limit(reason.clone(), index)
            } else {
                Said::Reason(reason.clone(), index)
            }
        }
        Answer::Constraint(constraint) => Said::Constraint(constraint.clone()),
        Answer::Options | Answer::Written(_) => return Err("states no answer to a read".into()),
    };
    let accepted = matches!(expected, Said::Accepted(..));
    let mut said = vec![("bytes", (engine.read)(&text))];
    for (before, after) in [
        ("", ""),
        ("A", "A"),
        ("/", "/"),
        ("@", "@"),
        (":", ":"),
        ("\u{e9}", "\u{e9}"),
        ("a.", ".b"),
    ] {
        let mut larger = before.as_bytes().to_vec();
        larger.extend(&text);
        larger.extend(after.as_bytes());
        let slice = &larger[before.len()..before.len() + text.len()];
        said.push(("a slice of bytes", (engine.read)(slice)));
    }
    if let Some(text) = units {
        said.push(("text", (engine.read)(text.as_bytes())));
    }
    if case.options.is_empty() {
        said.extend((engine.plain)(&text, units));
        if !engine.is_any {
            return Err("a parser of no option is not the parser of the plain reads".into());
        }
        if (engine.plain_valid)(&text) != accepted {
            return Err(format!("the plain is_valid answered {}", !accepted));
        }
    }
    for (entry, said) in said {
        if !agrees(&expected, &said) {
            return Err(format!("{entry}: expected {expected:?}, answered {said:?}"));
        }
    }
    if (engine.valid)(&text) != accepted {
        return Err(format!("is_valid answered {}", !accepted));
    }
    if let Said::Constraint(name) = &expected {
        (engine.value)(&text, name)?;
    }
    Ok(Asking::Asked)
}

/// The limits that the hub's README lists, which is read once.
fn limits() -> &'static std::collections::BTreeSet<String> {
    static LIMITS: std::sync::OnceLock<std::collections::BTreeSet<String>> =
        std::sync::OnceLock::new();
    LIMITS.get_or_init(|| {
        let directory = suite::directory("ltr8-internet", "LTR8_HUB_INTERNET");
        let contract = std::fs::read_to_string(directory.join("README.md")).expect("a README");
        suite::limits_of(&contract)
    })
}

/// An accepted answer holds the value, and the written text where the case states one.
fn agrees(expected: &Said, said: &Said) -> bool {
    match (expected, said) {
        (Said::Accepted(value, written), Said::Accepted(got, got_written)) => {
            if value != got {
                return false;
            }
            match written {
                Some(written) => got_written.as_deref() == Some(written.as_str()),
                // A case states no text where the format writes none, or the library writes one
                // that the suite does not ask for.
                None => true,
            }
        }
        _ => expected == said,
    }
}

fn judge_value(case: &Case) -> Result<Asking, String> {
    let Asked::Value(value) = &case.asked else {
        return Err("is an expansion with no value".into());
    };
    if !case.options.is_empty() {
        return Err("is a write with options".into());
    }
    let written = write(&case.format, value)?;
    match (&case.answer, written) {
        (Answer::Written(expected), Ok(text)) if *expected == text => Ok(Asking::Asked),
        (Answer::Written(expected), Ok(other)) => {
            Err(format!("expected the text {expected}, wrote {other:?}"))
        }
        (Answer::Reason(reason, None), Err(found)) if *reason == found => Ok(Asking::Asked),
        (Answer::Reason(reason, index), Ok(other)) => Err(format!(
            "expected the refusal {reason} at {index:?}, answered {other:?}"
        )),
        (_, Err(fault)) => Err(fault),
        (answer, _) => Err(format!(
            "a value with the answer {}",
            match answer {
                Answer::Accepted(..) => "accepted",
                _ => "another",
            }
        )),
    }
}

/// The families of the suite and the cases of each, as the hub's README states them.
const FAMILIES: [(&str, usize); 40] = [
    ("address-options", 164),
    ("choice-eui-colon", 12),
    ("choice-host", 12),
    ("choice-host-name", 56),
    ("choice-host-port", 19),
    ("choice-ipv6-mixed", 10),
    ("choice-length-limit", 331),
    ("choice-mailbox", 60),
    ("cidr", 159),
    ("cidr-options", 185),
    ("cidr-written", 11),
    ("eui", 225),
    ("eui-written", 14),
    ("host", 117),
    ("host-name-idna", 524),
    ("host-name-ldh", 160),
    ("host-patterns", 521),
    ("host-port", 188),
    ("host-port-options", 186),
    ("ipv4", 208),
    ("ipv6", 223),
    ("ipv6-written", 98),
    ("iri-characters", 410),
    ("mailbox", 160),
    ("mailbox-options", 304),
    ("module-tables", 53),
    ("octets", 1493),
    ("punycode", 188),
    ("reference-options", 163),
    ("reference-structure", 216),
    ("rfc3492", 44),
    ("rfc3986", 140),
    ("rfc3987", 32),
    ("rfc6570", 303),
    ("sampled", 165),
    ("uri-characters", 293),
    ("uri-template", 550),
    ("uri-template-expansion", 428),
    ("uri-template-options", 92),
    ("uritemplate-test", 145),
];

/// The formats and the cases of each.
const FORMATS: [(&str, usize); 17] = [
    ("cidr4", 204),
    ("cidr4-network", 142),
    ("cidr6", 155),
    ("cidr6-network", 89),
    ("eui48", 257),
    ("eui64", 214),
    ("host", 286),
    ("host-name", 1202),
    ("host-port", 536),
    ("ipv4", 412),
    ("ipv6", 514),
    ("iri-reference", 963),
    ("mailbox", 974),
    ("punycode", 201),
    ("uri-reference", 892),
    ("uri-template", 954),
    ("uri-template-expansion", 667),
];

#[test]
fn the_port_answers_every_case() {
    let suite = suite::read(&suite::directory("ltr8-internet", "LTR8_HUB_INTERNET"));
    let mut failures = Vec::new();
    let (mut lone, mut not_unicode, mut other_family, mut octets, mut unspeakable) =
        (0, 0, 0, 0, 0);
    let mut skipped = 0;
    let mut families: BTreeMap<String, usize> = BTreeMap::new();
    let mut formats: BTreeMap<String, usize> = BTreeMap::new();
    let (mut too_long, mut prefix_of_composite) = (0, 0);
    for case in &suite.cases {
        let family = case.id.split('.').next().expect("a family").to_owned();
        *families.entry(family).or_default() += 1;
        *formats.entry(case.format.clone()).or_default() += 1;
        let holds_lone = matches!(case.asked, Asked::LoneSurrogates)
            || suite::holds_lone(&Value::Object(case.options.clone()))
            || matches!(&case.asked, Asked::Value(value) if suite::holds_lone(value));
        let is_not_unicode = matches!(&case.answer, Answer::Reason(r, _) if r == "NOT_UNICODE");
        if matches!(&case.answer, Answer::Reason(r, _) if r == "TOO_LONG")
            && matches!(case.asked, Asked::Value(_))
        {
            too_long += 1;
        }
        if matches!(&case.answer, Answer::Reason(r, _) if r == "PREFIX_OF_COMPOSITE") {
            prefix_of_composite += 1;
        }
        lone += usize::from(holds_lone);
        not_unicode += usize::from(is_not_unicode);
        if matches!(case.asked, Asked::Octets(_)) {
            octets += 1;
        }
        if holds_lone || is_not_unicode {
            skipped += 1;
            continue;
        }
        match judge(case) {
            Ok(Asking::Asked) => {}
            Ok(Asking::Unspeakable) => unspeakable += 1,
            Ok(Asking::OtherFamily) => {
                other_family += 1;
                skipped += 1;
            }
            Err(what) => failures.push(format!("{}: {what}", case.id)),
        }
    }
    let ran = suite.cases.len() - skipped;
    println!(
        "{} files, {ran} cases run, {} passed, {skipped} skipped for the capabilities \
         lone_surrogates ({lone}), NOT_UNICODE ({not_unicode}) and other_family_network \
         ({other_family}), {} faults; {unspeakable} of those run state an option that its type \
         cannot hold; octets {octets}, TOO_LONG {too_long}, PREFIX_OF_COMPOSITE {prefix_of_composite}",
        suite.files,
        ran - failures.len(),
        suite.faults.len()
    );
    assert!(suite.faults.is_empty(), "{:#?}", suite.faults);
    assert!(
        failures.is_empty(),
        "{} failed: {failures:#?}",
        failures.len()
    );
    // The counts are of the commit that the suite is pinned to, so that none goes unasked unseen.
    assert_eq!(
        families,
        BTreeMap::from(FAMILIES.map(|(n, c)| (n.to_owned(), c)))
    );
    assert_eq!(
        formats,
        BTreeMap::from(FORMATS.map(|(n, c)| (n.to_owned(), c)))
    );
    assert_eq!(
        (suite.files, suite.cases.len(), ran, skipped),
        (40, 8662, 8532, 130)
    );
    // The README's table of capabilities is held to the cases that mark each: a declaration that
    // marks no case, or a skip that none marks, is a failure.
    assert_eq!(
        suite.capabilities,
        BTreeMap::from([
            ("lone_surrogates".to_owned(), 116),
            ("octets".to_owned(), 1541),
            ("NOT_UNICODE".to_owned(), 5),
            ("TOO_LONG".to_owned(), 8),
            ("PREFIX_OF_COMPOSITE".to_owned(), 20),
            ("other_family_network".to_owned(), 14),
        ])
    );
    assert_eq!(
        lone, 116,
        "the declaration of lone_surrogates marks the cases it skips"
    );
    assert_eq!(
        not_unicode, 5,
        "the declaration of NOT_UNICODE marks the cases it skips"
    );
    assert_eq!(
        other_family, 14,
        "the declaration of other_family_network marks its cases"
    );
    assert_eq!(
        (octets, too_long, prefix_of_composite),
        (1541, 8, 20),
        "the capabilities asked"
    );
    assert_eq!(
        unspeakable, 20,
        "the cases of an option no type holds are run, as refusals"
    );
}

#[test]
fn a_suite_that_is_not_fetched_fails() {
    let result = std::panic::catch_unwind(|| suite::cases_in(Path::new("/nonexistent/hub")));
    assert!(result.is_err());
}
