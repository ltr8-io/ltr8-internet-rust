//! Asks the library every case of the hub's conformance suite.

// A reader's closures name the library's functions by a call: their generic text types are
// inferred from it.
#![allow(clippy::redundant_closure, clippy::type_complexity)]

mod suite;

use std::collections::BTreeMap;
use std::path::Path;
use std::rc::Rc;

use ltr8_internet::{
    AddressParserError, EuiError, EuiFormat, EuiWidth, Host, HostError, HostFormat, HostName,
    HostNameFormat, HostNameParserError, HostParts, HostPort, HostPortFormat, HostPortParserError,
    Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat, Ipv6Network,
    Ipv6NetworkFormat, Iri, IriFormat, IriGrammar, IriParserError, IriParts, Mailbox,
    MailboxFormat, MailboxParserError, NetworkParserError, PunycodeError, UriTemplate,
    UriTemplateFormat, UriTemplateParserError, decode_punycode, encode_punycode,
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
    /// The reads of one format, which answer alike, did not.
    Disagreement(String),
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
refusal!(EuiError, syntax);

impl Refusal for NetworkParserError {
    fn said(&self) -> Said {
        match self {
            NetworkParserError::Syntax { reason, index, .. } => {
                Said::Reason(reason.code().into(), Some(*index))
            }
            NetworkParserError::HostBits { .. } => Said::Constraint("zero_host_bits".into()),
            NetworkParserError::Bound { constraint, .. }
            | NetworkParserError::Constraint { constraint, .. } => {
                Said::Constraint(constraint.name().into())
            }
            other => panic!("{other:?} is no refusal of the suite"),
        }
    }
}
refusal!(HostNameParserError, both);
refusal!(HostError, syntax);

/// A refusal of a kind of its own for a bound or a length is the suite's constraint.
macro_rules! kinds {
    ($error:ident, $($kind:ident),+) => {
        impl Refusal for $error {
            fn said(&self) -> Said {
                match self {
                    $error::Syntax { reason, index, .. } => {
                        Said::Reason(reason.code().into(), (*index).index())
                    }
                    $( $error::$kind { constraint, .. } => Said::Constraint(constraint.name().into()), )+
                    other => panic!("{other:?} is no refusal of the suite"),
                }
            }
        }
    };
}

kinds!(HostPortParserError, Constraint, Bound);
kinds!(MailboxParserError, Length);
kinds!(IriParserError, Length, Constraint);
kinds!(UriTemplateParserError, Length, Bound);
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
    /// What a format asks of a text it reads, with the text the case states it writes: that the
    /// value and its parts are written to it, into a text and into octets, and read back, and
    /// that the text as given is written as given. A reader of no format asks nothing.
    accepted: Box<dyn Fn(&[u8], Option<&str>) -> Result<(), String>>,
}

/// No question of a write, for a reader of no format.
fn nothing_written() -> Box<dyn Fn(&[u8], Option<&str>) -> Result<(), String>> {
    Box::new(|_, _| Ok(()))
}

/// Asks every read of a format, which agree: the read, the read of the text as given, the read by
/// a value function, each quiet form and the check. What `read` says is the answer.
macro_rules! ask {
    ($format:expr, $text:expr, $shape:expr, $parts:expr, $value:expr) => {{
        let (format, text) = (&$format, $text);
        let read = format.read(text);
        let said = said(read.clone(), $shape);
        let mut parted: Vec<String> = Vec::new();
        if read
            .as_ref()
            .ok()
            .map(|value| format!("{:?}", $parts(value)))
            != format.read_value(text, $value).ok()
        {
            parted.push("read_value".into());
        }
        let checks = [
            (
                "try_read",
                format.try_read(text).ok_or(()) == read.clone().map_err(|_| ()),
            ),
            (
                "read_str",
                format.read_str(text).map(|_| ()) == read.clone().map(|_| ()),
            ),
            (
                "read_str's text",
                format
                    .read_str(text)
                    .ok()
                    .is_none_or(|given| given.as_bytes() == text),
            ),
            (
                "try_read_str",
                format.try_read_str(text).is_some() == read.is_ok(),
            ),
            (
                "try_read_value",
                format.try_read_value(text, $value) == format.read_value(text, $value).ok(),
            ),
            ("is_valid", format.is_valid(text) == read.is_ok()),
            ("write_str", {
                // The text as given is written where it is read, refused as the read refuses it,
                // and refused with nothing appended.
                std::str::from_utf8(text).map_or(true, |given| {
                    let mut sink = String::new();
                    let wrote = format.write_str(&mut sink, given);
                    wrote.clone().err() == read.clone().err()
                        && format.is_writable_str(given) == read.is_ok()
                        && sink == if wrote.is_ok() { given } else { "" }
                })
            }),
        ];
        parted.extend(
            checks
                .iter()
                .filter(|(_, agree)| !agree)
                .map(|(name, _)| (*name).to_owned()),
        );
        if parted.is_empty() {
            said
        } else {
            Said::Disagreement(format!("{parted:?} answer otherwise than read: {said:?}"))
        }
    }};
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

/// A value written by a format, by value and by parts, into a text and into octets, each after
/// what the sink held: each writes the same text, or each refuses alike and writes nothing.
fn writes<E: std::fmt::Debug + PartialEq>(
    by_value: impl Fn(&mut String) -> Result<(), E>,
    by_parts: impl Fn(&mut String) -> Result<(), E>,
    into_octets: impl Fn(&mut Vec<u8>) -> Result<(), E>,
) -> Result<Result<String, E>, String> {
    let (mut value, mut parts, mut octets) = (
        String::from("before"),
        String::from("before"),
        b"before".to_vec(),
    );
    let answers = (
        by_value(&mut value),
        by_parts(&mut parts),
        into_octets(&mut octets),
    );
    if answers.0 != answers.1 || answers.0 != answers.2 {
        return Err(format!("the writes part: {answers:?}"));
    }
    if value != parts || value.as_bytes() != octets {
        return Err(format!(
            "the writes wrote {value:?}, {parts:?} and {octets:?}"
        ));
    }
    match answers.0 {
        Ok(()) => Ok(Ok(value["before".len()..].to_owned())),
        Err(error) if value == "before" => Ok(Err(error)),
        Err(_) => Err("a refused write wrote".into()),
    }
}

/// The text as given goes both ways under every option: `write_str` appends what `read_str` reads,
/// unchanged, and refuses as the read does.
macro_rules! as_given {
    ($format:expr, $text:expr) => {{
        let (format, text): (_, &[u8]) = (&$format, $text);
        match std::str::from_utf8(text) {
            Ok(given) => {
                let mut again = String::new();
                let wrote = format.write_str(&mut again, given);
                if wrote.clone().err() != format.read(text).err() {
                    return Err(format!("write_str answers {wrote:?}, which read does not"));
                }
                if format.is_writable_str(given) != wrote.is_ok() {
                    return Err("is_writable_str answers otherwise than write_str".into());
                }
                if wrote.is_ok() && again != given {
                    return Err(format!("write_str wrote {again:?}"));
                }
                Ok(())
            }
            Err(_) => Ok(()),
        }
    }};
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
    ($name:ident, $format:ident, $network:ident, $addr:ident, $bits:ident, $v6:expr) => {
        fn $name(o: &Opts) -> Reading<Made> {
            o.known(&["within", "excluding"])?;
            let mut builder = $format::builder();
            if let Some(within) = networks!(o, "within", $network, $v6) {
                builder = builder.within(&within);
            }
            if let Some(excluding) = networks!(o, "excluding", $network, $v6) {
                builder = builder.excluding(&excluding);
            }
            let Ok(format) = builder.build() else {
                return Ok(Made::Refused);
            };
            // A format built again from its accessors is the same format.
            let mut again = $format::builder();
            if let Some(within) = format.within() {
                again = again.within(within);
            }
            if let Some(excluding) = format.excluding() {
                again = again.excluding(excluding);
            }
            if again.build().as_ref() != Ok(&format) {
                return Err(Stop::Fault(
                    "a format built from its accessors is another".into(),
                ));
            }
            let format = Rc::new(format);
            let shape = |address: &std::net::$addr| {
                (json!(hex(&address.octets())), Some(address.to_string()))
            };
            let parts = |address: &std::net::$addr| $bits::from(*address);
            let (reads, checks, judges, writer) = (
                format.clone(),
                format.clone(),
                format.clone(),
                format.clone(),
            );
            Ok(Made::Engine(Engine {
                read: Box::new(move |t| ask!(reads, t, shape, parts, |a| format!("{a:?}"))),
                valid: Box::new(move |t| checks.is_valid(t)),
                value: Box::new(move |t, name| {
                    let address = $format::STANDARD.read(t).map_err(|e| format!("{e:?}"))?;
                    // A value the read refuses is one the write refuses, with the same error.
                    let read = judges.read(t).err();
                    let written = judges.write(&mut String::new(), address).err();
                    if read != written || judges.is_writable(address) {
                        return Err(format!("the write answers {written:?}, the read {read:?}"));
                    }
                    match written.map(|error| error.said()) {
                        Some(Said::Constraint(found)) if found == name => Ok(()),
                        other => Err(format!("a write refused for {other:?}, not {name}")),
                    }
                }),
                plain: Box::new(move |t, _| {
                    vec![(
                        "the plain read",
                        ask!($format::STANDARD, t, shape, parts, |a| format!("{a:?}")),
                    )]
                }),
                plain_valid: Box::new(move |t| $format::STANDARD.is_valid(t)),
                is_any: *format == $format::STANDARD,
                accepted: Box::new(move |t, written| {
                    let address = writer.read(t).map_err(|e| format!("{e:?}"))?;
                    let wrote = writes(
                        |sink| writer.write(sink, address),
                        |sink| writer.write_parts(sink, $bits::from(address)),
                        |sink| writer.write(sink, address),
                    )?
                    .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
                    if written.is_some_and(|written| written != wrote) {
                        return Err(format!("the format wrote {wrote:?}"));
                    }
                    if !writer.is_writable(address)
                        || !writer.is_writable_parts($bits::from(address))
                    {
                        return Err("is_writable answers false for what is written".into());
                    }
                    if writer.read(&wrote).as_ref() != Ok(&address) {
                        return Err("what is written reads as another address".into());
                    }
                    as_given!(writer, t)
                }),
            }))
        }
    };
}

address_engine!(
    address4,
    Ipv4AddressFormat,
    Ipv4Network,
    Ipv4Addr,
    u32,
    false
);
address_engine!(
    address6,
    Ipv6AddressFormat,
    Ipv6Network,
    Ipv6Addr,
    u128,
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
    ($name:ident, $format:ident, $network:ident, $bits:ident, $v6:expr, $with_options:expr) => {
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
                // The read that admits host bits is the network's own, and no format's.
                return Ok(Made::Engine(Engine {
                    read: Box::new(move |t| said($network::parse(t), shape)),
                    valid: Box::new(|t| $network::is_valid(t)),
                    value: Box::new(|_, _| Ok(())),
                    plain: Box::new(plain),
                    plain_valid: Box::new(|t| $network::is_valid(t)),
                    is_any: true,
                    accepted: nothing_written(),
                }));
            }
            o.known(&["min_prefix", "max_prefix", "within", "excluding"])?;
            let mut builder = $format::builder();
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
            let Ok(format) = builder.build() else {
                return Ok(Made::Refused);
            };
            let mut again = $format::builder();
            again = again
                .min_prefix(format.min_prefix())
                .max_prefix(format.max_prefix());
            if let Some(within) = format.within() {
                again = again.within(within);
            }
            if let Some(excluding) = format.excluding() {
                again = again.excluding(excluding);
            }
            if again.build().as_ref() != Ok(&format) {
                return Err(Stop::Fault(
                    "a format built from its accessors is another".into(),
                ));
            }
            let format = Rc::new(format);
            let parts =
                |network: &$network| ($bits::from(network.address()), network.prefix_length());
            let (reads, checks, judges, writer) = (
                format.clone(),
                format.clone(),
                format.clone(),
                format.clone(),
            );
            Ok(Made::Engine(Engine {
                read: Box::new(move |t| {
                    ask!(reads, t, shape, parts, |a, b| format!("{:?}", (a, b)))
                }),
                valid: Box::new(move |t| checks.is_valid(t)),
                value: Box::new(move |t, name| {
                    let network = $network::parse(t).map_err(|e| format!("{e:?}"))?;
                    let read = judges.read(t).err();
                    let written = judges.write(&mut String::new(), network).err();
                    let (bits, length) = parts(&network);
                    let by_parts = judges.write_parts(&mut String::new(), bits, length).err();
                    if read != written || written != by_parts || judges.is_writable(network) {
                        return Err(format!("the write answers {written:?}, the read {read:?}"));
                    }
                    match written.map(|error| error.said()) {
                        Some(Said::Constraint(found)) if found == name => Ok(()),
                        other => Err(format!("a write refused for {other:?}, not {name}")),
                    }
                }),
                plain: Box::new(move |t, _| {
                    vec![(
                        "the format of no option",
                        ask!($format::STANDARD, t, shape, parts, |a, b| format!(
                            "{:?}",
                            (a, b)
                        )),
                    )]
                }),
                plain_valid: Box::new(|t| $format::STANDARD.is_valid(t)),
                is_any: *format == $format::STANDARD,
                accepted: Box::new(move |t, written| {
                    let network = writer.read(t).map_err(|e| format!("{e:?}"))?;
                    let (bits, length) = parts(&network);
                    let wrote = writes(
                        |sink| writer.write(sink, network),
                        |sink| writer.write_parts(sink, bits, length),
                        |sink| writer.write(sink, network),
                    )?
                    .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
                    if written.is_some_and(|written| written != wrote) {
                        return Err(format!("the format wrote {wrote:?}"));
                    }
                    if !writer.is_writable(network) || !writer.is_writable_parts(bits, length) {
                        return Err("is_writable answers false for what is written".into());
                    }
                    if writer.read(&wrote).as_ref() != Ok(&network) {
                        return Err("what is written reads as another network".into());
                    }
                    as_given!(writer, t)
                }),
            }))
        }
    };
}

network_engine!(cidr4, Ipv4NetworkFormat, Ipv4Network, u32, false, false);
network_engine!(cidr6, Ipv6NetworkFormat, Ipv6Network, u128, true, false);
network_engine!(
    cidr4_network,
    Ipv4NetworkFormat,
    Ipv4Network,
    u32,
    false,
    true
);
network_engine!(
    cidr6_network,
    Ipv6NetworkFormat,
    Ipv6Network,
    u128,
    true,
    true
);

fn eui_engine(o: &Opts, width: EuiWidth) -> Reading<Made> {
    o.known(&[])?;
    let format = EuiFormat::builder()
        .width(width)
        .build()
        .map_err(|e| e.to_string())?;
    if format != EuiFormat::new(width) || EuiFormat::new(format.width()) != format {
        return Err(Stop::Fault("a format of the width is another".into()));
    }
    let shape = move |octets: &Vec<u8>| {
        let mut text = String::new();
        let _ = format.write(&mut text, octets);
        (json!(hex(octets)), Some(text))
    };
    // The value function is handed the octets as a number, the first the highest.
    let parts = |octets: &Vec<u8>| {
        octets
            .iter()
            .fold(0u64, |number, &octet| (number << 8) | u64::from(octet))
    };
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| {
            let said = ask!(format, t, shape, parts, |a| format!("{a:?}"));
            let number = format.read_u64(t).ok();
            if number != format.try_read_u64(t)
                || number != format.read(t).ok().map(|octets| parts(&octets))
            {
                return Said::Disagreement("read_u64 answers otherwise than read".into());
            }
            said
        }),
        valid: Box::new(move |t| format.is_valid(t)),
        value: Box::new(|_, _| Ok(())),
        plain: Box::new(move |t, _| {
            vec![(
                "the plain read",
                ask!(EuiFormat::new(width), t, shape, parts, |a| format!("{a:?}")),
            )]
        }),
        plain_valid: Box::new(move |t| EuiFormat::new(width).is_valid(t)),
        is_any: true,
        accepted: Box::new(move |t, written| {
            let number = format.read_u64(t).map_err(|e| format!("{e:?}"))?;
            let octets = format.read(t).map_err(|e| format!("{e:?}"))?;
            let wrote = writes(
                |sink| format.write_parts(sink, number),
                |sink| format.write(sink, &octets),
                |sink| format.write_parts(sink, number),
            )?
            .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
            if written.is_some_and(|written| written != wrote) {
                return Err(format!("the format wrote {wrote:?}"));
            }
            if !format.is_writable_parts(number) || !format.is_writable(&octets) {
                return Err("is_writable answers false for what is written".into());
            }
            if format.read_u64(&wrote) != Ok(number) {
                return Err("what is written reads as another EUI".into());
            }
            as_given!(format, t)
        }),
    }))
}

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

/// What a value function is handed of a host, as the value read gives it: so that the two are
/// compared.
fn host_key(host: &Host) -> String {
    match host {
        Host::Name(name) => format!("name {}", name.is_internationalized()),
        Host::Ipv4(address) => format!("ipv4 {}", u32::from(*address)),
        Host::Ipv6(address) => format!("ipv6 {}", u128::from(*address)),
        other => panic!("{other:?} is no host of the suite"),
    }
}

fn parts_key(parts: HostParts<'_>) -> String {
    match parts {
        HostParts::Name { idn, .. } => format!("name {idn}"),
        HostParts::Ipv4(bits) => format!("ipv4 {bits}"),
        HostParts::Ipv6(bits) => format!("ipv6 {bits}"),
        other => panic!("{other:?} is no host of the suite"),
    }
}

/// The parts of a host that a write by parts takes, of the text it was read from.
fn host_parts<'t>(host: &Host, text: &'t str) -> HostParts<'t> {
    match host {
        Host::Ipv4(address) => HostParts::Ipv4(u32::from(*address)),
        Host::Ipv6(address) => HostParts::Ipv6(u128::from(*address)),
        _ => HostParts::Name {
            text,
            idn: matches!(host, Host::Name(name) if name.is_internationalized()),
        },
    }
}

/// A value read under one format and written under the judging one is refused as the read of
/// its text is, for the constraint the case names.
fn refused_alike<E: Refusal + PartialEq + std::fmt::Debug>(
    read: Option<E>,
    written: Option<E>,
    writable: bool,
    name: &str,
) -> Result<(), String> {
    if read != written || writable {
        return Err(format!("the write answers {written:?}, the read {read:?}"));
    }
    match written.map(|error| error.said()) {
        Some(Said::Constraint(found)) if found == name => Ok(()),
        other => Err(format!("a write refused for {other:?}, not {name}")),
    }
}

fn host_name(o: &Opts) -> Reading<Made> {
    o.known(&["allow_idn"])?;
    let mut builder = HostNameFormat::builder();
    if let Some(allow) = o.boolean("allow_idn")? {
        builder = builder.allow_idn(allow);
    }
    let Ok(format) = builder.build() else {
        return Ok(Made::Refused);
    };
    if HostNameFormat::builder()
        .allow_idn(format.allow_idn())
        .build()
        != Ok(format)
    {
        return Err(Stop::Fault(
            "a format built from its accessors is another".into(),
        ));
    }
    let parts = |name: &HostName| name.is_internationalized();
    let value = |_given: &str, idn: bool| format!("{idn:?}");
    let given = move |t: &[u8]| {
        format
            .read_value(t, |given, _| given.as_bytes() == t)
            .unwrap_or(true)
    };
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| {
            if !given(t) {
                return Said::Disagreement("read_value is handed another text".into());
            }
            ask!(format, t, name_shape, parts, value)
        }),
        valid: Box::new(move |t| format.is_valid(t)),
        value: Box::new(move |t, name| {
            let value = HostNameFormat::STANDARD
                .read(t)
                .map_err(|e| format!("{e:?}"))?;
            refused_alike(
                format.read(t).err(),
                format.write(&mut String::new(), &value).err(),
                format.is_writable(&value),
                name,
            )
        }),
        plain: Box::new(move |t, text| {
            let mut by = vec![(
                "the plain read",
                ask!(HostNameFormat::STANDARD, t, name_shape, parts, value),
            )];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<HostName>(), name_shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| HostNameFormat::STANDARD.is_valid(t)),
        is_any: format == HostNameFormat::STANDARD,
        accepted: Box::new(move |t, written| {
            let name = format.read(t).map_err(|e| format!("{e:?}"))?;
            let wrote = writes(
                |sink| format.write(sink, &name),
                |sink| format.write_str(sink, name.unicode()),
                |sink| format.write(sink, &name),
            )?
            .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
            if written.is_some_and(|written| written != wrote) {
                return Err(format!("the format wrote {wrote:?}"));
            }
            if !format.is_writable(&name) {
                return Err("is_writable answers false for what is written".into());
            }
            if format.read(&wrote).as_ref() != Ok(&name) {
                return Err("what is written reads as another name".into());
            }
            as_given!(format, t)
        }),
    }))
}

fn host(o: &Opts) -> Reading<Made> {
    o.known(&[])?;
    let format = HostFormat::STANDARD;
    if format != HostFormat::default() {
        return Err(Stop::Fault("the default is another format".into()));
    }
    let shape = |host: &Host| (host_shape(host), Some(host.to_string()));
    let parts = |host: &Host| host_key(host);
    let value = |parts: HostParts<'_>| format!("{:?}", parts_key(parts));
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| ask!(format, t, shape, parts, value)),
        valid: Box::new(move |t| format.is_valid(t)),
        value: Box::new(|_, _| Ok(())),
        // The format of no option is the one there is, which `read` asked.
        plain: Box::new(move |_, text| {
            let mut by = vec![];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<Host>(), shape)));
            }
            by
        }),
        plain_valid: Box::new(move |t| format.is_valid(t)),
        is_any: true,
        accepted: Box::new(move |t, written| {
            let host = format.read(t).map_err(|e| format!("{e:?}"))?;
            let text = host.to_string();
            let wrote = writes(
                |sink| format.write(sink, &host),
                |sink| format.write_parts(sink, host_parts(&host, &text)),
                |sink| format.write(sink, &host),
            )?
            .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
            if written.is_some_and(|written| written != wrote) {
                return Err(format!("the format wrote {wrote:?}"));
            }
            if !format.is_writable(&host) || !format.is_writable_parts(host_parts(&host, &text)) {
                return Err("is_writable answers false for what is written".into());
            }
            if format.read(&wrote).as_ref() != Ok(&host) {
                return Err("what is written reads as another host".into());
            }
            // The parts a read hands are those a write by parts takes.
            let again = format
                .read_value(t, |parts| {
                    let mut sink = String::new();
                    format.write_parts(&mut sink, parts).map(|()| sink)
                })
                .map_err(|e| format!("{e:?}"))?
                .map_err(|e| format!("the parts read are refused: {e:?}"))?;
            if format.read(&again).as_ref() != Ok(&host) {
                return Err("the parts read are written as another host".into());
            }
            as_given!(format, t)
        }),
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

/// A host and port's host's own text, as `Display` writes it: a name's U-label form.
fn host_text(host_port: &HostPort) -> String {
    match host_port.host() {
        Host::Name(name) => name.unicode().to_owned(),
        other => other.to_string(),
    }
}

fn host_port(o: &Opts) -> Reading<Made> {
    o.known(&["allow_idn", "allow_no_port", "min_port", "max_port"])?;
    let mut builder = HostPortFormat::builder();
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
    let Ok(format) = builder.build() else {
        return Ok(Made::Refused);
    };
    let again = HostPortFormat::builder()
        .allow_idn(format.allow_idn())
        .allow_no_port(format.allow_no_port())
        .min_port(format.min_port())
        .max_port(format.max_port())
        .build();
    if again != Ok(format) {
        return Err(Stop::Fault(
            "a format built from its accessors is another".into(),
        ));
    }
    let parts = |host_port: &HostPort| (host_key(host_port.host()), host_port.port());
    let value = |parts: HostParts<'_>, port: Option<u16>| format!("{:?}", (parts_key(parts), port));
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| ask!(format, t, host_port_shape, parts, value)),
        valid: Box::new(move |t| format.is_valid(t)),
        value: Box::new(move |t, name| {
            let value = HostPortFormat::STANDARD
                .read(t)
                .map_err(|e| format!("{e:?}"))?;
            let text = host_text(&value);
            let by_parts = format
                .write_parts(
                    &mut String::new(),
                    host_parts(value.host(), &text),
                    value.port(),
                )
                .err();
            let written = format.write(&mut String::new(), &value).err();
            if by_parts != written
                || format.is_writable_parts(host_parts(value.host(), &text), value.port())
            {
                return Err(format!("the write by parts answers {by_parts:?}"));
            }
            refused_alike(
                format.read(t).err(),
                written,
                format.is_writable(&value),
                name,
            )
        }),
        plain: Box::new(move |t, text| {
            let mut by = vec![(
                "the plain read",
                ask!(HostPortFormat::STANDARD, t, host_port_shape, parts, value),
            )];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<HostPort>(), host_port_shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| HostPortFormat::STANDARD.is_valid(t)),
        is_any: format == HostPortFormat::STANDARD,
        accepted: Box::new(move |t, written| {
            let host_port = format.read(t).map_err(|e| format!("{e:?}"))?;
            let text = host_text(&host_port);
            let parts = host_parts(host_port.host(), &text);
            let wrote = writes(
                |sink| format.write(sink, &host_port),
                |sink| format.write_parts(sink, parts, host_port.port()),
                |sink| format.write(sink, &host_port),
            )?
            .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
            if written.is_some_and(|written| written != wrote) {
                return Err(format!("the format wrote {wrote:?}"));
            }
            if !format.is_writable(&host_port) || !format.is_writable_parts(parts, host_port.port())
            {
                return Err("is_writable answers false for what is written".into());
            }
            if format.read(&wrote).as_ref() != Ok(&host_port) {
                return Err("what is written reads as another host and port".into());
            }
            let again = format
                .read_value(t, |parts, port| {
                    let mut sink = String::new();
                    format.write_parts(&mut sink, parts, port).map(|()| sink)
                })
                .map_err(|e| format!("{e:?}"))?
                .map_err(|e| format!("the parts read are refused: {e:?}"))?;
            if format.read(&again).as_ref() != Ok(&host_port) {
                return Err("the parts read are written as another host and port".into());
            }
            as_given!(format, t)
        }),
    }))
}

fn mailbox_shape(mailbox: &Mailbox) -> (Value, Option<String>) {
    (
        json!({ "domain": mailbox.domain(), "local_part": mailbox.local_part() }),
        None,
    )
}

/// A value whose text is its one spelling is written as that text, by value, as a text and into
/// octets, and read back.
macro_rules! text_written {
    ($format:expr, $t:expr, $written:expr, $value:ident) => {{
        let (format, t, written) = (&$format, $t, $written);
        let value = format.read(t).map_err(|e| format!("{e:?}"))?;
        let text = value.to_string();
        let wrote = writes(
            |sink| format.write(sink, &value),
            |sink| format.write_str(sink, &text),
            |sink| format.write(sink, &value),
        )?
        .map_err(|e| format!("a write of what was read is refused: {e:?}"))?;
        if written.is_some_and(|written| written != wrote) || wrote.as_bytes() != t {
            return Err(format!("the format wrote {wrote:?}"));
        }
        if !format.is_writable(&value) {
            return Err("is_writable answers false for what is written".into());
        }
        if format.read(&wrote).as_ref() != Ok(&value) {
            return Err(concat!("what is written reads as another ", stringify!($value)).into());
        }
        as_given!(format, t)
    }};
}

fn mailbox(o: &Opts) -> Reading<Made> {
    o.known(&[
        "min_length",
        "max_length",
        "allow_dot_atom_domain",
        "allow_internationalized",
    ])?;
    let mut builder = MailboxFormat::builder();
    if let Some(code_points) = o.integer::<u64>("min_length")? {
        builder = builder.min_length(code_points);
    }
    if let Some(code_points) = o.integer::<u64>("max_length")? {
        builder = builder.max_length(code_points);
    }
    if let Some(allow) = o.boolean("allow_dot_atom_domain")? {
        builder = builder.allow_dot_atom_domain(allow);
    }
    if let Some(allow) = o.boolean("allow_internationalized")? {
        builder = builder.allow_internationalized(allow);
    }
    let Ok(format) = builder.build() else {
        return Ok(Made::Refused);
    };
    let mut again = MailboxFormat::builder()
        .allow_dot_atom_domain(format.allow_dot_atom_domain())
        .allow_internationalized(format.allow_internationalized());
    if format.allow_dot_atom_domain() {
        again = again
            .min_length(format.min_length())
            .max_length(format.max_length());
    }
    if again.build() != Ok(format) {
        return Err(Stop::Fault(
            "a format built from its accessors is another".into(),
        ));
    }
    let parts = |mailbox: &Mailbox| mailbox.local_part().to_owned();
    let value = |given: &str, at: usize| format!("{:?}", given[..at].to_owned());
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| ask!(format, t, mailbox_shape, parts, value)),
        valid: Box::new(move |t| format.is_valid(t)),
        // Its options on the value are none: a mailbox's constraints are on the text.
        value: Box::new(|_, _| Ok(())),
        plain: Box::new(move |t, text| {
            let mut by = vec![(
                "the plain read",
                ask!(MailboxFormat::STANDARD, t, mailbox_shape, parts, value),
            )];
            if let Some(text) = text {
                by.push(("from_str", said(text.parse::<Mailbox>(), mailbox_shape)));
            }
            by
        }),
        plain_valid: Box::new(|t| MailboxFormat::STANDARD.is_valid(t)),
        is_any: format == MailboxFormat::STANDARD,
        accepted: Box::new(move |t, written| text_written!(format, t, written, mailbox)),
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

type Components = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<ltr8_internet::HostKind>,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
);

/// A reference's parts as its accessors answer them.
fn components(iri: &Iri) -> Components {
    let owned = |part: Option<&str>| part.map(str::to_owned);
    (
        owned(iri.scheme()),
        owned(iri.userinfo()),
        owned(iri.host()),
        iri.host_kind(),
        owned(iri.port()),
        iri.path().to_owned(),
        owned(iri.query()),
        owned(iri.fragment()),
    )
}

/// A reference's parts as a value function slices them from the text.
fn sliced(given: &str, parts: IriParts) -> Components {
    let part = |range: Option<std::ops::Range<usize>>| range.map(|range| given[range].to_owned());
    (
        part(parts.scheme()),
        part(parts.userinfo()),
        part(parts.host()),
        parts.host_kind(),
        part(parts.port()),
        given[parts.path()].to_owned(),
        part(parts.query()),
        part(parts.fragment()),
    )
}

fn reference(o: &Opts, grammar: IriGrammar) -> Reading<Made> {
    o.known(&[
        "min_length",
        "max_length",
        "allow_relative",
        "schemes",
        "allow_fragment",
    ])?;
    let begin = || IriFormat::builder().grammar(grammar);
    let mut builder = begin();
    let mut lengths = begin();
    if let Some(code_points) = o.integer::<u64>("min_length")? {
        builder = builder.min_length(code_points);
        lengths = lengths.min_length(code_points);
    }
    if let Some(code_points) = o.integer::<u64>("max_length")? {
        builder = builder.max_length(code_points);
        lengths = lengths.max_length(code_points);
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
    let Ok(format) = builder.build() else {
        return Ok(Made::Refused);
    };
    let mut again = IriFormat::builder()
        .grammar(format.grammar())
        .min_length(format.min_length())
        .max_length(format.max_length())
        .allow_relative(format.allow_relative())
        .allow_fragment(format.allow_fragment());
    if let Some(schemes) = format.schemes() {
        let schemes: Vec<&str> = schemes.iter().map(|scheme| &**scheme).collect();
        again = again.schemes(&schemes);
    }
    if again.build().as_ref() != Ok(&format) {
        return Err(Stop::Fault(
            "a format built from its accessors is another".into(),
        ));
    }
    let lengths = lengths.build().map_err(|e| e.to_string())?;
    let format = Rc::new(format);
    let (reads, checks, judges, writer) = (
        format.clone(),
        format.clone(),
        format.clone(),
        format.clone(),
    );
    let parts = |iri: &Iri| components(iri);
    let value = |given: &str, parts: IriParts| format!("{:?}", sliced(given, parts));
    let plain = IriFormat::new(grammar);
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| ask!(reads, t, iri_shape, parts, value)),
        valid: Box::new(move |t| checks.is_valid(t)),
        value: Box::new(move |t, name| {
            if matches!(name, "min_length" | "max_length") {
                return Ok(());
            }
            let value = lengths.read(t).map_err(|e| format!("{e:?}"))?;
            refused_alike(
                judges.read(t).err(),
                judges.write(&mut String::new(), &value).err(),
                judges.is_writable(&value),
                name,
            )
        }),
        plain: Box::new(move |t, _| {
            vec![(
                "the plain read",
                ask!(IriFormat::new(grammar), t, iri_shape, parts, value),
            )]
        }),
        plain_valid: Box::new(move |t| plain.is_valid(t)),
        is_any: *format == IriFormat::new(grammar),
        accepted: Box::new(move |t, written| text_written!(writer, t, written, reference)),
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
    let mut builder = UriTemplateFormat::builder();
    let mut lengths = UriTemplateFormat::builder();
    if let Some(code_points) = o.integer::<u64>("min_length")? {
        builder = builder.min_length(code_points);
        lengths = lengths.min_length(code_points);
    }
    if let Some(code_points) = o.integer::<u64>("max_length")? {
        builder = builder.max_length(code_points);
        lengths = lengths.max_length(code_points);
    }
    if let Some(level) = o.integer::<u8>("max_level")? {
        builder = builder.max_level(level);
    }
    let Ok(format) = builder.build() else {
        return Ok(Made::Refused);
    };
    let again = UriTemplateFormat::builder()
        .min_length(format.min_length())
        .max_length(format.max_length())
        .max_level(format.max_level())
        .build();
    if again != Ok(format) {
        return Err(Stop::Fault(
            "a format built from its accessors is another".into(),
        ));
    }
    let lengths = lengths.build().map_err(|e| e.to_string())?;
    let parts = |template: &UriTemplate| template.level();
    let value = |_given: &str, level: u8| format!("{level:?}");
    Ok(Made::Engine(Engine {
        read: Box::new(move |t| ask!(format, t, template_shape, parts, value)),
        valid: Box::new(move |t| format.is_valid(t)),
        value: Box::new(move |t, name| {
            if matches!(name, "min_length" | "max_length") {
                return Ok(());
            }
            let value = lengths.read(t).map_err(|e| format!("{e:?}"))?;
            refused_alike(
                format.read(t).err(),
                format.write(&mut String::new(), &value).err(),
                format.is_writable(&value),
                name,
            )
        }),
        plain: Box::new(move |t, _| {
            vec![(
                "the plain read",
                ask!(UriTemplateFormat::STANDARD, t, template_shape, parts, value),
            )]
        }),
        plain_valid: Box::new(|t| UriTemplateFormat::STANDARD.is_valid(t)),
        is_any: format == UriTemplateFormat::STANDARD,
        accepted: Box::new(move |t, written| text_written!(format, t, written, template)),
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
        accepted: nothing_written(),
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
        "eui48" => eui_engine(&o, EuiWidth::Eui48),
        "eui64" => eui_engine(&o, EuiWidth::Eui64),
        "host-name" => host_name(&o),
        "host" => host(&o),
        "host-port" => host_port(&o),
        "mailbox" => mailbox(&o),
        "uri-reference" => reference(&o, IriGrammar::Uri),
        "iri-reference" => reference(&o, IriGrammar::Iri),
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
            let address = std::net::Ipv4Addr::from(octets);
            let format = Ipv4AddressFormat::STANDARD;
            writes(
                |sink| format.write(sink, address),
                |sink| format.write_parts(sink, u32::from(address)),
                |sink| format.write(sink, address),
            )?
            .map_err(|e| format!("{e:?}"))?
        }
        "ipv6" => {
            let octets: [u8; 16] = unhex(&text(value)?)
                .try_into()
                .map_err(|_| "no 16 octets")?;
            let address = std::net::Ipv6Addr::from(octets);
            let format = Ipv6AddressFormat::STANDARD;
            writes(
                |sink| format.write(sink, address),
                |sink| format.write_parts(sink, u128::from(address)),
                |sink| format.write(sink, address),
            )?
            .map_err(|e| format!("{e:?}"))?
        }
        "cidr4" => {
            let octets: [u8; 4] = unhex(&text(&value["address"])?)
                .try_into()
                .map_err(|_| "no 4")?;
            let length =
                u8::try_from(number(value, "prefix_length")?).map_err(|e| e.to_string())?;
            let network = Ipv4Network::new(octets.into(), length).map_err(|e| format!("{e:?}"))?;
            network_written(
                &network.to_string(),
                network.host_bits_are_zero(),
                writes(
                    |sink| Ipv4NetworkFormat::STANDARD.write(sink, network),
                    |sink| {
                        Ipv4NetworkFormat::STANDARD.write_parts(
                            sink,
                            u32::from_be_bytes(octets),
                            length,
                        )
                    },
                    |sink| Ipv4NetworkFormat::STANDARD.write(sink, network),
                )?,
            )?
        }
        "cidr6" => {
            let octets: [u8; 16] = unhex(&text(&value["address"])?)
                .try_into()
                .map_err(|_| "no 16")?;
            let length =
                u8::try_from(number(value, "prefix_length")?).map_err(|e| e.to_string())?;
            let network = Ipv6Network::new(octets.into(), length).map_err(|e| format!("{e:?}"))?;
            network_written(
                &network.to_string(),
                network.host_bits_are_zero(),
                writes(
                    |sink| Ipv6NetworkFormat::STANDARD.write(sink, network),
                    |sink| {
                        Ipv6NetworkFormat::STANDARD.write_parts(
                            sink,
                            u128::from_be_bytes(octets),
                            length,
                        )
                    },
                    |sink| Ipv6NetworkFormat::STANDARD.write(sink, network),
                )?,
            )?
        }
        "eui48" | "eui64" => {
            let octets = unhex(&text(value)?);
            let format = EuiFormat::new(if format == "eui48" {
                EuiWidth::Eui48
            } else {
                EuiWidth::Eui64
            });
            let address = octets
                .iter()
                .fold(0u64, |number, &octet| (number << 8) | u64::from(octet));
            writes(
                |sink| format.write_parts(sink, address),
                |sink| format.write(sink, &octets),
                |sink| format.write_parts(sink, address),
            )?
            .map_err(|e| format!("{e:?}"))?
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

/// A network's text as `Display` writes it, host bits and all, which the format of no option
/// writes too where the network has none, and refuses for its host bits where it has some.
fn network_written(
    displayed: &str,
    zero: bool,
    format: Result<String, NetworkParserError>,
) -> Result<String, String> {
    match format {
        Ok(written) if zero && written == displayed => Ok(written),
        Err(NetworkParserError::HostBits { .. }) if !zero => Ok(displayed.to_owned()),
        other => Err(format!(
            "the format writes {other:?}, and Display {displayed:?}"
        )),
    }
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
    let template = UriTemplateFormat::STANDARD
        .read(template)
        .map_err(|e| format!("the template is refused: {e:?}"))?;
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
    if let Answer::Accepted(_, written) = &case.answer {
        (engine.accepted)(&text, written.as_deref())?;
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
    let mut not_unicode_alone = 0;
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
        not_unicode_alone += usize::from(is_not_unicode && !holds_lone);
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
         lone_surrogates ({lone}, the {not_unicode} of NOT_UNICODE among them) and \
         other_family_network ({other_family}), {} faults; {unspeakable} of those run state an \
         option that its type cannot hold; octets {octets}, TOO_LONG {too_long}, \
         PREFIX_OF_COMPOSITE {prefix_of_composite}",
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
    // The line names the cases of NOT_UNICODE within those of lone_surrogates, so that its figures
    // sum to the cases skipped; a case of the one outside the other would make the line untrue.
    assert_eq!(
        (not_unicode_alone, lone + other_family),
        (0, skipped),
        "each case of NOT_UNICODE holds a lone surrogate"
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
