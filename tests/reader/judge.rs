//! A case judged against a format of the port: every read in every form, every write into both
//! sinks, the checks, the write of a text, the spelling out of bounds and its read back, and the
//! read again of a value refused for a constraint. A format's types are erased behind `Asks`, so
//! that an adapter's formats of different types sit in one list.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use serde_json::Value;

use super::adapter::{
    Answer, Gives, Kind, Listing, Made, More, Options, Port, ReadEntry, Refusal, TOKEN, Takes,
    Target, Unit, WriteEntry, WriteText, Wrote,
};
use super::forms::{self, Form};
use super::json::{Json, same_json, shown};
use super::leak::{self, Source};
use super::suite::{COUNT, Case, Hub, LENGTHS, Reach, breaks, partner_of};

/// A format of the port, as its adapter states it.
pub struct Format<F, V> {
    pub name: &'static str,
    pub listing: Listing,
    /// The format made from a case's options, or its refusal of them, as data.
    pub make: fn(Option<&Options>) -> Made<F>,
    /// The short name of the type a refusal of options is.
    pub options_refusal: &'static str,
    /// The format of no option, by its name: `STANDARD`.
    pub standard: Option<(&'static str, F)>,
    /// The format built again from its accessors, where it has them.
    pub rebuilt: Option<fn(&F) -> F>,
    /// The host's value of a value as the hub states it, or why the host's types cannot make it.
    pub value: fn(&Json) -> Result<V, &'static str>,
    /// The value as the hub states it, of the host's.
    pub fields: fn(&V) -> Json,
    pub reads: Vec<ReadEntry<F, V>>,
    pub writes: Vec<WriteEntry<F, V>>,
    pub write_text: Option<WriteText<F>>,
    /// Each variant of an error type the format refuses with, and its kind.
    pub refusals: Vec<Refusal>,
    /// The bound a refusal carries for an option that is no integer, as the hub would state it,
    /// of the option's value; none where the reader is to hold no bound of it.
    pub option_figure: fn(&str, &Json) -> Option<Json>,
    /// The bound a refusal carries for an option the case does not set, which holds a default.
    pub default_figures: Vec<(&'static str, Json)>,
    /// The bound a limit's refusal carries, where it is not the README's figure: the port's
    /// answer, which the run lists.
    pub limit_bound: Option<fn(&str, &Case) -> Option<Json>>,
    /// Each writer's reason the port gives by its limit refusal, with that limit.
    pub writer_limits: Vec<(&'static str, &'static str)>,
    /// The options of a read again, as the README sets them, of the case's less those left out.
    pub read_again: fn(Options) -> Options,
    /// The digits of the run a bound of a run of digits bounds, in a text written.
    pub digit_run: Option<fn(&str, &str) -> Option<u64>>,
    /// Surroundings the hub's README states for a range, beside the reader's own.
    pub around: Vec<(&'static str, &'static str)>,
    /// The keys of a value read that a case may leave out, which are then not compared.
    pub partial: Vec<&'static str>,
    /// Each public function of the format's type the reader does not ask, with why.
    pub unasked: Vec<(&'static str, &'static str)>,
    /// What more the adapter asks of a case, and the names it asks.
    pub more: Option<More>,
    /// The types of the crate its make and its entries reach beside its own and its value's, as
    /// its builder's.
    pub reaches: Vec<&'static str>,
}

impl<F, V> Format<F, V> {
    /// A format with no entry point yet, and nothing stated but what it must.
    pub fn new(
        name: &'static str,
        listing: Listing,
        make: fn(Option<&Options>) -> Made<F>,
        value: fn(&Json) -> Result<V, &'static str>,
        fields: fn(&V) -> Json,
    ) -> Format<F, V> {
        Format {
            name,
            listing,
            make,
            options_refusal: "",
            standard: None,
            rebuilt: None,
            value,
            fields,
            reads: Vec::new(),
            writes: Vec::new(),
            write_text: None,
            refusals: Vec::new(),
            option_figure: |_, _| None,
            default_figures: Vec::new(),
            limit_bound: None,
            writer_limits: Vec::new(),
            read_again: |options| options,
            digit_run: None,
            around: Vec::new(),
            partial: Vec::new(),
            unasked: Vec::new(),
            more: None,
            reaches: Vec::new(),
        }
    }
}

/// A format as the reader asks it, its types erased.
pub trait Asks {
    fn name(&self) -> &'static str;
    fn listing(&self) -> &Listing;
    /// The full name of the format's type.
    fn type_name(&self) -> &'static str;
    fn writer_limits(&self) -> &[(&'static str, &'static str)];
    /// Every difference between the port and one case.
    fn judge(&self, hub: &Hub, case: &Case) -> Vec<String>;
    /// What the shape of a case asks, each name with its times, from the case and the adapter's
    /// entries alone.
    fn required(&self, hub: &Hub, case: &Case) -> BTreeMap<String, u64>;
    /// The names of the functions the entries call, and those the adapter says it does not ask.
    fn members(&self) -> (BTreeSet<&'static str>, Vec<(&'static str, &'static str)>);
    /// The format's refusals as the adapter states them.
    fn refusals(&self) -> &[Refusal];
    /// What the run notes of the format.
    fn notes(&self) -> Vec<String>;
    /// The types of the crate the format's statement reaches: its own, its value's, and those
    /// the adapter names.
    fn asked_types(&self) -> Vec<&'static str>;
}

/// The refusal the contract asks of an answer.
#[derive(Clone, Debug, PartialEq)]
pub struct Expected {
    pub kind: Kind,
    pub name: String,
    pub index: Index,
    pub count: CountRule,
    /// The figures its bound may be, where they are known.
    pub bounds: Option<Vec<Json>>,
    pub bound_required: bool,
}

/// What an expected refusal holds of an index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Index {
    /// None is compared, as of a write.
    Free,
    /// The refusal names no position.
    None,
    At(usize),
}

/// What an expected refusal holds of a count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CountRule {
    Absent,
    Is(u64),
    /// A count that breaks the length at its bound.
    Breaks(String, u64),
    /// Any, or none.
    Free,
}

impl Expected {
    pub fn text(&self) -> String {
        let at = match self.index {
            Index::Free => String::new(),
            Index::None => " at no index".to_string(),
            Index::At(i) => format!(" at {i}"),
        };
        let count = match &self.count {
            CountRule::Is(n) => format!(" of the count {n}"),
            CountRule::Breaks(l, b) => format!(" of a count that breaks {l} {b}"),
            _ => String::new(),
        };
        format!("{} {}{at}{count}", self.kind.word(), self.name)
    }
}

/// What an answer is held to: a refusal, or a value and its text.
#[derive(Clone, Debug)]
enum Want {
    Refused(Expected),
    Accepted(Json),
}

/// What a write is held to.
#[derive(Clone, Debug)]
enum Writes {
    Written(String),
    Refused(Expected),
}

/// The name of each sink a write is asked into, and whether it has room past what it holds.
pub const SINKS: [(&str, bool, bool); 4] = [
    ("String", false, false),
    ("String with room", false, true),
    ("Vec<u8>", true, false),
    ("Vec<u8> with room", true, true),
];

/// Whether an answer is one an entry point of a kind gives: a quiet read and a check build no
/// error.
pub fn fits(gives: Gives, answer: &Answer) -> bool {
    matches!(
        (gives, answer),
        (Gives::Raising, Answer::Value(_) | Answer::Refused(_))
            | (Gives::Quiet, Answer::Value(_) | Answer::Absent)
            | (Gives::Check, Answer::Bool(_))
            | (
                Gives::Borrowed,
                Answer::Borrowed { .. } | Answer::Refused(_)
            )
            | (
                Gives::ByValue,
                Answer::Called {
                    answer: Some(_),
                    ..
                }
            )
            | (
                Gives::QuietBorrowed,
                Answer::Borrowed { .. } | Answer::Absent
            )
            | (
                Gives::QuietByValue,
                Answer::Called {
                    answer: None | Some(Ok(_)),
                    ..
                }
            )
    )
}

/// The figures a limit's refusal may carry as its bound: the adapter's statement of the case,
/// or else the README's one figure, or of a range the end a negative text passes, or the other.
fn limit_figures<F, V>(
    hub: &Hub,
    fmt: &Format<F, V>,
    case: &Case,
    limit: &str,
) -> Option<Vec<Json>> {
    if let Some(stated) = fmt.limit_bound.and_then(|f| f(limit, case)) {
        return Some(vec![stated]);
    }
    let row = hub
        .readme
        .as_ref()?
        .limits
        .iter()
        .find(|r| r.refusal == limit && r.reads.contains(&case.format))?;
    let (low, high) = row.ends?;
    let negative = match (&case.input, &case.octets) {
        (Some(text), _) => text.points.first() == Some(&u32::from('-')),
        (None, Some(octets)) => octets.first() == Some(&b'-'),
        _ => false,
    };
    let end = if low != high && negative { low } else { high };
    Some(vec![number(end)])
}

fn number(n: i128) -> Json {
    if let Ok(n) = i64::try_from(n) {
        Value::from(n)
    } else if let Ok(n) = u64::try_from(n) {
        Value::from(n)
    } else {
        Value::String(n.to_string())
    }
}

fn constraint_bounds<F, V>(
    hub: &Hub,
    fmt: &Format<F, V>,
    case: &Case,
    name: &str,
) -> (Option<Vec<Json>>, bool) {
    if LENGTHS.contains(&name) {
        let bound = hub
            .readme
            .as_ref()
            .and_then(|r| r.length_bound(&case.format, case.options.as_ref(), name));
        return (bound.map(|b| vec![Value::from(b)]), bound.is_some());
    }
    match case.option(name) {
        Some(set) if set.is_i64() || set.is_u64() => (Some(vec![set.clone()]), false),
        Some(set) => ((fmt.option_figure)(name, set).map(|f| vec![f]), false),
        None => (
            fmt.default_figures
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, f)| vec![f.clone()]),
            false,
        ),
    }
}

fn count_rule(hub: &Hub, refused: &Options) -> CountRule {
    if hub.adapter.declares(COUNT) {
        return CountRule::Free;
    }
    match refused.get(COUNT).and_then(Json::as_u64) {
        Some(n) => CountRule::Is(n),
        None => CountRule::Absent,
    }
}

/// The refusal a read of the case is asked to give.
fn read_expected<F, V>(hub: &Hub, fmt: &Format<F, V>, case: &Case, refused: &Options) -> Expected {
    let facts = hub.facts(&case.format);
    if let Some(reason) = refused.get("reason").and_then(Json::as_str) {
        let index = match refused.get("index").and_then(Json::as_u64) {
            Some(i) => Index::At(i as usize),
            None => Index::None,
        };
        if facts.limits.contains(reason) {
            return Expected {
                kind: Kind::Limit,
                name: reason.to_string(),
                index,
                count: CountRule::Absent,
                bounds: limit_figures(hub, fmt, case, reason),
                bound_required: true,
            };
        }
        return Expected {
            kind: Kind::Syntax,
            name: reason.to_string(),
            index,
            count: CountRule::Absent,
            bounds: None,
            bound_required: false,
        };
    }
    let name = refused
        .get("constraint")
        .and_then(Json::as_str)
        .unwrap_or_default();
    let count = count_rule(hub, refused);
    if facts.limits.contains(name) {
        return Expected {
            kind: Kind::Limit,
            name: name.to_string(),
            index: Index::None,
            count,
            bounds: limit_figures(hub, fmt, case, name),
            bound_required: true,
        };
    }
    let (bounds, bound_required) = constraint_bounds(hub, fmt, case, name);
    Expected {
        kind: Kind::Constraint,
        name: name.to_string(),
        index: Index::None,
        count,
        bounds,
        bound_required,
    }
}

/// The refusal a write is asked to give (The kind of a write's refusal); no index is compared.
fn write_expected<F, V>(
    hub: &Hub,
    fmt: &Format<F, V>,
    case: &Case,
    refused: &Options,
    count: CountRule,
) -> Expected {
    let facts = hub.facts(&case.format);
    let free = |count: CountRule| {
        if hub.adapter.declares(COUNT) {
            CountRule::Free
        } else {
            count
        }
    };
    if let Some(reason) = refused.get("reason").and_then(Json::as_str) {
        if facts.writer_reasons.contains(reason) {
            if let Some((_, limit)) = fmt.writer_limits.iter().find(|(r, _)| *r == reason) {
                return Expected {
                    kind: Kind::Limit,
                    name: limit.to_string(),
                    index: Index::Free,
                    count: CountRule::Absent,
                    bounds: limit_figures(hub, fmt, case, limit),
                    bound_required: true,
                };
            }
        }
        let kind = if facts.writer_reasons.contains(reason) {
            Kind::Unwritable
        } else if facts.limits.contains(reason) {
            Kind::Limit
        } else {
            Kind::Syntax
        };
        return Expected {
            kind,
            name: reason.to_string(),
            index: Index::Free,
            count: CountRule::Absent,
            bounds: None,
            bound_required: false,
        };
    }
    let name = refused
        .get("constraint")
        .and_then(Json::as_str)
        .unwrap_or_default();
    if facts.limits.contains(name) {
        return Expected {
            kind: Kind::Limit,
            name: name.to_string(),
            index: Index::Free,
            count: free(count),
            bounds: limit_figures(hub, fmt, case, name),
            bound_required: true,
        };
    }
    let (bounds, bound_required) = constraint_bounds(hub, fmt, case, name);
    Expected {
        kind: Kind::Constraint,
        name: name.to_string(),
        index: Index::Free,
        count: free(count),
        bounds,
        bound_required,
    }
}

/// The words a plant gives a refusal of a read: the text read, its octets in hexadecimal, or a
/// figure of the text that no altered read keeps.
fn planted_words(hub: &Hub, read: &[u8], port: &mut Port) {
    if hub.plant.leak {
        port.display
            .push_str(&format!(" {}", String::from_utf8_lossy(read)));
    }
    if hub.plant.leak_hex {
        for b in read {
            port.display.push_str(&format!("{b:02x}"));
        }
    }
    if hub.plant.words_of_text {
        let sum: u64 = read.iter().map(|b| u64::from(*b)).sum();
        port.display.push_str(&format!(" #{sum}"));
    }
}

/// What differs between the port's refusal and the one the contract asks, or none.
pub fn refusal_differs(
    hub: &Hub,
    port: &Port,
    expected: &Expected,
    map: &dyn Fn(usize) -> Result<usize, String>,
) -> Option<String> {
    let said = &port.said;
    if hub.on("the kind") && said.kind != expected.kind {
        return Some(format!("the kind {}", said.kind.word()));
    }
    if hub.on("the name") && said.name != expected.name {
        return Some(format!("the name {}", said.name));
    }
    if hub.on("the index") {
        match (expected.index, said.index) {
            (Index::None, Some(_)) => {
                return Some("an index, where the refusal names no position".to_string());
            }
            (Index::At(_), None) => return Some("no index".to_string()),
            (Index::At(want), Some(at)) => match map(at) {
                Err(fault) => return Some(format!("an index at no place: {fault}")),
                Ok(at) if at != want => return Some(format!("the index {at}")),
                Ok(_) => {}
            },
            _ => {}
        }
    }
    if hub.on("the count") {
        match (&expected.count, said.count) {
            (CountRule::Absent, Some(n)) => {
                return Some(format!("the count {n}, where the refusal holds none"));
            }
            (CountRule::Is(want), got) if got != Some(*want) => {
                return Some(format!("the count {got:?}"));
            }
            (CountRule::Breaks(length, bound), got)
                if !got.is_some_and(|n| breaks(length, *bound, n)) =>
            {
                return Some(format!(
                    "the count {got:?}, which breaks no {length} of {bound}"
                ));
            }
            _ => {}
        }
    }
    if hub.on("the bound") {
        match (&said.bound, &expected.bounds) {
            (None, Some(bounds)) if expected.bound_required && !bounds.is_empty() => {
                return Some(format!("no bound, where the bound is {}", bounds[0]));
            }
            (Some(bound), Some(bounds)) if !bounds.iter().any(|b| same_json(b, bound)) => {
                return Some(format!("the bound {bound}, where it is {}", bounds[0]));
            }
            _ => {}
        }
    }
    None
}

/// The hub's spelling of an identifier of `Debug`: `MaxLength` is `max_length` or `MAX_LENGTH`.
pub fn snake(identifier: &str) -> String {
    let mut out = String::new();
    for (i, c) in identifier.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Every identifier a `Debug` text of a field holds.
fn identifiers(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| w.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .collect()
}

/// What in a refusal departs from what the adapter states of the format's refusals, and from what
/// the error's own `Debug` holds.
pub fn port_faults(hub: &Hub, refusals: &[Refusal], format: &str, port: &Port) -> Vec<String> {
    let mut out = Vec::new();
    let crate_root = format!("{}::", hub.adapter.crate_name);
    if port.type_name == "planted" {
        return out;
    }
    if hub.on("the crate's own") && !port.type_name.starts_with(&crate_root) {
        out.push(format!(
            "the refusal is a {}, no type of the crate",
            port.type_name
        ));
    }
    let row = refusals
        .iter()
        .find(|r| r.type_name == port.short_type() && r.variant == port.variant);
    if hub.on("the type and variant") {
        match row {
            None => out.push(format!(
                "the refusal is {}::{}, which the adapter states of no kind of {format}",
                port.short_type(),
                port.variant
            )),
            Some(row) if row.kind != port.said.kind => out.push(format!(
                "the adapter reads {}::{} as {}, and states it of {}",
                port.short_type(),
                port.variant,
                port.said.kind.word(),
                row.kind.word()
            )),
            Some(row) if !row.names.is_empty() && !row.names.contains(&port.said.name.as_str()) => {
                out.push(format!(
                    "the adapter reads {}::{} as {}, which it states of none of its names",
                    port.short_type(),
                    port.variant,
                    port.said.name
                ))
            }
            Some(_) => {}
        }
    }
    if hub.on("no source") && !port.sourceless {
        out.push("its source() is some: no refusal keeps a cause".to_string());
    }
    if hub.on("the adapter reads the error's fields") {
        let field = |name: &str| port.fields.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        let figure = |text: &str| -> Option<Option<u64>> {
            if text == "None" {
                return Some(None);
            }
            let inner = text
                .strip_prefix("Some(")
                .and_then(|t| t.strip_suffix(')'))
                .unwrap_or(text);
            inner.parse::<u64>().ok().map(Some)
        };
        for (name, said) in [
            ("index", port.said.index.map(|i| i as u64)),
            ("count", port.said.count),
        ] {
            match field(name).map(|t| figure(t)) {
                Some(Some(held)) if held != said => out.push(format!(
                    "the adapter reads the {name} {said:?}, and the error holds {held:?}"
                )),
                None if said.is_some() => out.push(format!(
                    "the adapter reads the {name} {said:?}, which the error holds no field of"
                )),
                _ => {}
            }
        }
        if let (Some(Value::Number(said)), Some(Some(Some(held)))) =
            (&port.said.bound, field("bound").map(|t| figure(t)))
        {
            if said.as_u64() != Some(held) {
                out.push(format!(
                    "the adapter reads the bound {said}, and the error holds {held}"
                ));
            }
        }
        let mut idents: Vec<&str> = vec![port.variant.as_str()];
        for (_, value) in &port.fields {
            idents.extend(identifiers(value));
        }
        let named = idents.iter().any(|i| {
            let s = snake(i);
            port.said.name == s || port.said.name == s.to_ascii_uppercase()
        });
        if !named {
            out.push(format!(
                "the adapter reads the name {}, which the error's Debug names not",
                port.said.name
            ));
        }
    }
    out
}

/// What the input of a read is, for the questions of a refusal.
struct Asked<'a> {
    form: &'a Form,
    /// The text read, as a string, where it is one.
    text: Option<&'a str>,
    /// Whether the case's index counts octets.
    octet_index: bool,
}

impl<F: Copy + PartialEq + Debug + 'static, V: 'static> Format<F, V> {
    fn tallied(&self, rest: &str) -> String {
        format!("{}: {rest}", self.name)
    }

    /// Notes a question to the tally; none is asked where a plant drops it.
    fn ask(&self, hub: &Hub, rest: &str) -> Option<String> {
        let name = self.tallied(rest);
        if hub.plant.drop.contains(&name) {
            return None;
        }
        hub.tally.borrow_mut().note(&name);
        Some(name)
    }

    fn made(&self, hub: &Hub, options: Option<&Options>, out: &mut Vec<String>) -> Option<F> {
        self.ask(hub, "make")?;
        match (self.make)(options) {
            Made::Format(f) => {
                if let Some(rebuilt) = self.rebuilt {
                    if self.ask(hub, "rebuilt from its accessors").is_some()
                        && hub.on("a format is a value")
                        && (rebuilt(&f) != f || hub.plant.unequal)
                    {
                        out.push(format!(
                            "the format of {} is not == to one built again from its accessors",
                            shown(&Value::Object(options.cloned().unwrap_or_default()))
                        ));
                    }
                }
                Some(f)
            }
            Made::Refused(refusal) => {
                out.push(format!("the options made no format: {}", refusal.display));
                None
            }
            Made::Unstated(why) => {
                hub.tally
                    .borrow_mut()
                    .note(&self.tallied(&format!("held by no format: {why}")));
                None
            }
        }
    }

    /// The formats a case is asked of: the one its options make, and the standard where it sets
    /// none, which is the one of no option.
    fn asked(&self, hub: &Hub, case: &Case, out: &mut Vec<String>) -> Vec<F> {
        let Some(made) = self.made(hub, case.options.as_ref(), out) else {
            return Vec::new();
        };
        let mut formats = vec![made];
        if let (None, Some((name, standard))) = (&case.options, &self.standard) {
            if self.ask(hub, name).is_some() {
                if hub.on("a format is a value") && (*standard != made || hub.plant.unequal) {
                    out.push(format!("{name} is not == to the format of no option"));
                }
                formats.push(*standard);
            }
        }
        formats
    }

    fn judge_options_refused(&self, hub: &Hub, case: &Case, out: &mut Vec<String>) {
        if self.ask(hub, "make").is_none() {
            return;
        }
        match (self.make)(case.options.as_ref()) {
            Made::Format(_) => out.push("the options made a format, expected a refusal".into()),
            Made::Refused(refusal) => {
                let crate_root = format!("{}::", hub.adapter.crate_name);
                let own = refusal.type_name.starts_with(&crate_root) && !hub.plant.foreign_options;
                let named = super::adapter::short_type(refusal.type_name) == self.options_refusal;
                if hub.on("the refusal of options") && !(own && named) {
                    out.push(format!(
                        "the options were refused by a {}, and the adapter states {}",
                        refusal.type_name, self.options_refusal
                    ));
                }
            }
            Made::Unstated(why) => {
                hub.tally
                    .borrow_mut()
                    .note(&self.tallied(&format!("held by no format: {why}")));
            }
        }
    }

    /// One entry asked of one form: the answer, after any plant, and the value read.
    fn call_read(
        &self,
        hub: &Hub,
        entry: &ReadEntry<F, V>,
        f: &F,
        form: &Form,
        tallied: &str,
    ) -> (Answer, Option<V>) {
        let (start, end) = match (form.ranged, hub.plant.reach) {
            (true, Some(Reach::FromStart)) => (0, form.end),
            (true, Some(Reach::ToEnd)) => (form.start, form.buffer.len()),
            _ => (form.start, form.end),
        };
        let mut buffer = Vec::with_capacity(form.buffer.len());
        buffer.extend_from_slice(&form.buffer);
        let (mut answer, value) = match entry.takes {
            Takes::Str => {
                let text = String::from_utf8(buffer).unwrap_or_default();
                let slice = text.get(start..end).unwrap_or("");
                (entry.call)(f, super::adapter::Given::Str(slice))
            }
            Takes::Octets => (entry.call)(f, super::adapter::Given::Octets(&buffer[start..end])),
        };
        if let Some(plant) = &hub.plant.answer {
            plant(tallied, &mut answer);
        }
        let value = match answer {
            Answer::Value(_) => value,
            _ => None,
        };
        (answer, value)
    }

    fn index_map<'a>(
        &self,
        entry: &ReadEntry<F, V>,
        asked: &'a Asked<'a>,
    ) -> impl Fn(usize) -> Result<usize, String> + 'a {
        let unit = entry.unit;
        move |at: usize| -> Result<usize, String> {
            if asked.octet_index {
                let len = asked.form.end - asked.form.start;
                return if at <= len {
                    Ok(at)
                } else {
                    Err(format!("the index {at} is past the octets' end, at {len}"))
                };
            }
            let text = asked.text.unwrap_or_default();
            match unit {
                Unit::Octets => forms::code_point_of_octet(text, at),
                Unit::CodePoints => {
                    let len = text.chars().count();
                    if at <= len {
                        Ok(at)
                    } else {
                        Err(format!("the index {at} is past the text's end, at {len}"))
                    }
                }
                Unit::Utf16 => forms::code_point_of_utf16(text, at),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn judge_read(
        &self,
        hub: &Hub,
        case: &Case,
        entry: &ReadEntry<F, V>,
        form: &Form,
        f: &F,
        want: &Want,
        out: &mut Vec<String>,
    ) {
        let Some(tallied) = self.ask(hub, &format!("{}({})", entry.name, form.name)) else {
            return;
        };
        let (mut answer, _) = self.call_read(hub, entry, f, form, &tallied);
        if let Answer::Refused(port) = &mut answer {
            planted_words(hub, &form.buffer[form.start..form.end], port);
        }
        let text = case.input_str();
        let asked = Asked {
            form,
            text,
            octet_index: case.octets.is_some(),
        };
        let map = self.index_map(entry, &asked);
        let kind = entry_gives(entry);
        let said = |what: String| format!("{tallied} {what}");
        if hub.on("the answer's kind") && !fits(kind, &answer) {
            out.push(said(format!(
                "answered {}, which it gives not",
                answer.text()
            )));
            return;
        }
        match (want, &answer) {
            (Want::Accepted(accepted), _) => {
                if let Some(fault) = self.accepted_fault(hub, accepted, &answer) {
                    out.push(said(fault));
                }
            }
            (Want::Refused(expected), Answer::Refused(port)) => {
                self.refused_faults(hub, case, &tallied, port, expected, &map, out);
                let again = |altered: &str| -> Option<Port> {
                    let form = Form {
                        name: form.name.clone(),
                        takes: entry.takes,
                        buffer: altered.as_bytes().to_vec(),
                        start: 0,
                        end: altered.len(),
                        ranged: false,
                    };
                    match self.call_read(hub, entry, f, &form, &tallied).0 {
                        Answer::Refused(mut port) => {
                            planted_words(hub, altered.as_bytes(), &mut port);
                            Some(port)
                        }
                        _ => None,
                    }
                };
                let source = Source::of_read(case, form);
                for fault in leak::leak_faults(hub, case, port, &source, Some(&again)) {
                    out.push(said(fault));
                }
            }
            (Want::Refused(_), Answer::Absent) => {}
            (Want::Refused(_), Answer::Bool(false)) => {}
            (Want::Refused(expected), Answer::Called { answer, calls }) => {
                if hub.on("the value function") && !calls.is_empty() {
                    out.push(said(format!(
                        "called the value function {} times, and refused",
                        calls.len()
                    )));
                }
                match answer {
                    Some(Err(port)) => {
                        self.refused_faults(hub, case, &tallied, port, expected, &map, out)
                    }
                    Some(Ok(_)) => out.push(said(format!(
                        "accepted, expected the refusal {}",
                        expected.text()
                    ))),
                    None => {}
                }
            }
            (Want::Refused(expected), other) => out.push(said(format!(
                "answered {}, expected the refusal {}",
                other.text(),
                expected.text()
            ))),
        }
    }

    fn accepted_fault(&self, hub: &Hub, accepted: &Json, answer: &Answer) -> Option<String> {
        let whether = self.listing.answers_whether;
        match answer {
            Answer::Value(value) => {
                let held = self.trimmed(value, accepted);
                (hub.on("the value") && !same_json(&held, accepted))
                    .then(|| format!("answered {}, expected {}", shown(&held), shown(accepted)))
            }
            Answer::Bool(b) => {
                let want = if whether {
                    accepted.as_bool() == Some(*b)
                } else {
                    *b
                };
                (hub.on("the verdict") && !want).then(|| format!("answered {b}"))
            }
            Answer::Borrowed { same, shown } => (hub.on("the text as given") && !same)
                .then(|| format!("answered {shown}, and not the text given")),
            Answer::Called { answer, calls } => {
                if !hub.on("the value function") {
                    return None;
                }
                match answer {
                    Some(Ok(token)) if calls.len() == 1 && *token == TOKEN => {
                        let held = self.trimmed(&calls[0], accepted);
                        (!same_json(&held, accepted)).then(|| {
                            format!(
                                "handed the value function {}, expected {}",
                                shown(&held),
                                shown(accepted)
                            )
                        })
                    }
                    Some(Ok(token)) => Some(format!(
                        "answered {token}, the function called {} times, and not what the \
                         function made",
                        calls.len()
                    )),
                    Some(Err(port)) => {
                        Some(format!("refused, {}", Answer::Refused(port.clone()).text()))
                    }
                    None => Some(format!(
                        "answered nothing, the function called {} times",
                        calls.len()
                    )),
                }
            }
            other => Some(format!(
                "answered {}, expected {}",
                other.text(),
                shown(accepted)
            )),
        }
    }

    /// A value read, less the keys the format's `partial` names that the case leaves out.
    fn trimmed(&self, value: &Json, accepted: &Json) -> Json {
        match (value, accepted) {
            (Value::Object(map), Value::Object(want)) if !self.partial.is_empty() => {
                let mut map = map.clone();
                for key in &self.partial {
                    if !want.contains_key(*key) {
                        map.remove(*key);
                    }
                }
                Value::Object(map)
            }
            _ => value.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn refused_faults(
        &self,
        hub: &Hub,
        _case: &Case,
        tallied: &str,
        port: &Port,
        expected: &Expected,
        map: &dyn Fn(usize) -> Result<usize, String>,
        out: &mut Vec<String>,
    ) {
        if let Some(differs) = refusal_differs(hub, port, expected, map) {
            out.push(format!(
                "{tallied} refused with {}: {differs}, expected {}",
                Answer::Refused(port.clone()).text(),
                expected.text()
            ));
        }
        for fault in port_faults(hub, &self.refusals, self.name, port) {
            out.push(format!("{tallied}: {fault}"));
        }
    }

    fn value_read(&self, f: &F, case: &Case, text: Option<&str>) -> Option<V> {
        let entry = self.reads.iter().find(|e| {
            e.gives_value
                && match (text, &case.octets) {
                    (Some(_), _) => e.takes == Takes::Str,
                    (None, Some(_)) => e.takes == Takes::Octets,
                    _ => false,
                }
        })?;
        let given = match (text, &case.octets) {
            (Some(text), _) => super::adapter::Given::Str(text),
            (None, Some(octets)) => super::adapter::Given::Octets(octets),
            _ => return None,
        };
        (entry.call)(f, given).1
    }

    #[allow(clippy::too_many_arguments)]
    fn judge_writes(
        &self,
        hub: &Hub,
        case: &Case,
        formats: &[F],
        value: &V,
        _fields: &Json,
        want: &Writes,
        again: &str,
        out: &mut Vec<String>,
    ) {
        let plain = case.options.is_none() && again.is_empty();
        for (at, f) in formats.iter().enumerate() {
            for entry in &self.writes {
                if entry.standard_only && !(plain && at == 0) {
                    continue;
                }
                if entry.of == super::adapter::Of::Parts && !parts_made(entry, value) {
                    for _ in SINKS {
                        let declined = format!("declined by {}{again}", entry.name);
                        self.ask(hub, &declined);
                    }
                    continue;
                }
                let mut answers: Vec<(&str, Wrote)> = Vec::new();
                for (sink, octets, room) in SINKS {
                    let rest = format!("{}({sink}){again}", entry.name);
                    let Some(tallied) = self.ask(hub, &rest) else {
                        continue;
                    };
                    let Some(mut wrote) =
                        write_into(hub, octets, room, |into| (entry.call)(f, value, into))
                    else {
                        out.push(format!("{tallied} was declined, and its parts were made"));
                        continue;
                    };
                    if let Some(plant) = &hub.plant.wrote {
                        plant(&tallied, &mut wrote);
                    }
                    self.judge_wrote(hub, case, &tallied, &wrote, want, out);
                    answers.push((sink, wrote));
                }
                if hub.on("the sinks answer alike") {
                    if let Some(fault) = alike(&answers) {
                        out.push(format!("{}{again}: {fault}", self.tallied(entry.name)));
                    }
                }
                if let Some((name, check)) = &entry.check {
                    let Some(tallied) = self.ask(hub, &format!("{name}{again}")) else {
                        continue;
                    };
                    let Some(mut said) = check(f, value).map(Answer::Bool) else {
                        continue;
                    };
                    if let Some(plant) = &hub.plant.answer {
                        plant(&tallied, &mut said);
                    }
                    let writes = matches!(want, Writes::Written(_));
                    if hub.on("the check of a write")
                        && !matches!(said, Answer::Bool(b) if b == writes)
                    {
                        out.push(format!(
                            "{tallied} answered {}, where the write {}",
                            said.text(),
                            if writes { "writes" } else { "refuses" }
                        ));
                    }
                }
            }
        }
    }

    fn judge_wrote(
        &self,
        hub: &Hub,
        case: &Case,
        tallied: &str,
        wrote: &Wrote,
        want: &Writes,
        out: &mut Vec<String>,
    ) {
        let kept = wrote.after.starts_with(&wrote.before);
        if hub.on("the sink is kept") && !kept {
            out.push(format!("{tallied} did not keep what the sink held"));
            return;
        }
        let appended = &wrote.after[wrote.before.len().min(wrote.after.len())..];
        match (want, &wrote.answer) {
            (Writes::Written(text), Ok(())) => {
                if hub.on("the text written") && appended != text.as_bytes() {
                    out.push(format!(
                        "{tallied} wrote {:?}, expected {text:?}",
                        String::from_utf8_lossy(appended)
                    ));
                }
            }
            (Writes::Written(text), Err(port)) => out.push(format!(
                "{tallied} refused with {}, expected to write {text:?}",
                Answer::Refused(port.clone()).text()
            )),
            (Writes::Refused(expected), Ok(())) => out.push(format!(
                "{tallied} wrote {:?}, expected the refusal {}",
                String::from_utf8_lossy(appended),
                expected.text()
            )),
            (Writes::Refused(expected), Err(port)) => {
                if hub.on("a refused write writes nothing")
                    && (wrote.after != wrote.before || wrote.capacity.0 != wrote.capacity.1)
                {
                    out.push(format!(
                        "{tallied} refused, and changed the sink: {} octets to {}, of a capacity \
                         {} to {}",
                        wrote.before.len(),
                        wrote.after.len(),
                        wrote.capacity.0,
                        wrote.capacity.1
                    ));
                }
                let declared = hub.adapter.declares(super::suite::WRITE_REASONS);
                if !declared {
                    let none = |_: usize| Ok(0);
                    if let Some(differs) = refusal_differs(hub, port, expected, &none) {
                        out.push(format!(
                            "{tallied} refused with {}: {differs}, expected {}",
                            Answer::Refused(port.clone()).text(),
                            expected.text()
                        ));
                    }
                }
                for fault in port_faults(hub, &self.refusals, self.name, port) {
                    out.push(format!("{tallied}: {fault}"));
                }
                let source = Source::of_write(case);
                for fault in leak::leak_faults(hub, case, port, &source, None) {
                    out.push(format!("{tallied} {fault}"));
                }
            }
        }
    }

    fn judge_write_text(&self, hub: &Hub, case: &Case, formats: &[F], out: &mut Vec<String>) {
        let (Some(entry), Some(text)) = (&self.write_text, case.input_str()) else {
            return;
        };
        let want = match &case.refused {
            None => Writes::Written(text.to_string()),
            Some(refused) => Writes::Refused(read_expected(hub, self, case, refused)),
        };
        let around = (hub.around.before.as_str(), hub.around.after.as_str());
        for f in formats {
            for (ranged, form) in [(false, "a str"), (true, "a range of a str")] {
                if ranged && !entry.ranged {
                    continue;
                }
                let mut answers: Vec<(&str, Wrote)> = Vec::new();
                for (sink, octets, room) in SINKS {
                    let rest = format!("{}({form}, {sink})", entry.name);
                    let Some(tallied) = self.ask(hub, &rest) else {
                        continue;
                    };
                    let larger = format!("{}{text}{}", around.0, around.1);
                    let given = if ranged {
                        &larger[around.0.len()..around.0.len() + text.len()]
                    } else {
                        text
                    };
                    let Some(mut wrote) =
                        write_into(hub, octets, room, |into| Some((entry.call)(f, given, into)))
                    else {
                        continue;
                    };
                    if let Some(plant) = &hub.plant.wrote {
                        plant(&tallied, &mut wrote);
                    }
                    match (&want, &wrote.answer) {
                        (Writes::Refused(expected), Err(port)) => {
                            let map = |at: usize| forms::code_point_of_octet(text, at);
                            let changed =
                                wrote.after != wrote.before || wrote.capacity.0 != wrote.capacity.1;
                            if changed && hub.on("a refused write writes nothing") {
                                out.push(format!("{tallied} refused, and changed the sink"));
                            }
                            self.refused_faults(hub, case, &tallied, port, expected, &map, out);
                            let source = Source::of_text(text);
                            for fault in leak::leak_faults(hub, case, port, &source, None) {
                                out.push(format!("{tallied} {fault}"));
                            }
                        }
                        _ => self.judge_wrote(hub, case, &tallied, &wrote, &want, out),
                    }
                    answers.push((sink, wrote));
                }
                if hub.on("the sinks answer alike") {
                    if let Some(fault) = alike(&answers) {
                        out.push(format!("{}: {fault}", self.tallied(entry.name)));
                    }
                }
                if let Some((name, check)) = entry.check {
                    if ranged && !entry.check_ranged {
                        continue;
                    }
                    let Some(tallied) = self.ask(hub, &format!("{name}({form})")) else {
                        continue;
                    };
                    let larger = format!("{}{text}{}", around.0, around.1);
                    let given = if ranged {
                        &larger[around.0.len()..around.0.len() + text.len()]
                    } else {
                        text
                    };
                    let mut said = Answer::Bool(check(f, given));
                    if let Some(plant) = &hub.plant.answer {
                        plant(&tallied, &mut said);
                    }
                    let writes = matches!(want, Writes::Written(_));
                    if hub.on("the check of a write")
                        && !matches!(said, Answer::Bool(b) if b == writes)
                    {
                        out.push(format!("{tallied} answered {}", said.text()));
                    }
                }
            }
        }
    }

    /// A spelling out of bounds: the bounds `written` breaks, each with whether the case sets
    /// it, the first first; whether it is past the ceiling; and the refusal of the write of the
    /// value read under the case's options, or none where it writes `written`.
    fn spelling(&self, hub: &Hub, case: &Case) -> Option<Spelling> {
        let written = case.written.as_ref()?.string.as_ref()?;
        let readme = hub.readme.as_ref()?;
        case.accepted.as_ref()?;
        let count = written.chars().count() as u64;
        let mut found: Vec<(String, bool, bool, Option<Expected>)> = Vec::new();
        for length in self.text_lengths() {
            let bound = readme.length_bound(&case.format, case.options.as_ref(), length);
            if let Some(bound) = bound.filter(|b| breaks(length, *b, count)) {
                let _ = bound;
                let ceiling = (length == "max_length")
                    .then(|| readme.length_ceiling(&case.format, case.options.as_ref()))
                    .flatten();
                let past = ceiling.is_some_and(|c| count > c);
                let refused = constraint_of(length);
                let expected = write_expected(hub, self, case, &refused, CountRule::Is(count));
                found.push((
                    length.to_string(),
                    case.option(length).is_some(),
                    past,
                    Some(expected),
                ));
            }
        }
        for row in &readme.digit_bounds {
            if !row.formats.contains(&case.format) {
                continue;
            }
            let set = case.option(&row.option).and_then(Json::as_u64);
            let figure = set.or_else(|| {
                self.default_figures
                    .iter()
                    .find(|(n, _)| *n == row.option)
                    .and_then(|(_, f)| f.as_u64())
            });
            let run = self.digit_run.and_then(|d| d(&row.option, written));
            if let (Some(figure), Some(run)) = (figure, run) {
                if run > figure {
                    let kind = if hub.facts(&case.format).limits.contains(&row.reason) {
                        Kind::Limit
                    } else {
                        Kind::Syntax
                    };
                    let expected = Expected {
                        kind,
                        name: row.reason.clone(),
                        index: Index::Free,
                        count: CountRule::Absent,
                        bounds: None,
                        bound_required: false,
                    };
                    found.push((row.option.clone(), set.is_some(), false, Some(expected)));
                }
            }
        }
        for exact in &readme.exact_bounds {
            if exact.formats.contains(&case.format) && case.option(&exact.name).is_some() {
                let partner = partner_of(hub, case, &exact.name);
                let refused = constraint_of(&exact.name);
                let expected =
                    partner.map(|_| write_expected(hub, self, case, &refused, CountRule::Free));
                found.push((exact.name.clone(), true, false, expected));
            }
        }
        if found.is_empty() {
            return None;
        }
        Some(Spelling {
            broken: found.iter().map(|(b, s, _, _)| (b.clone(), *s)).collect(),
            past_ceiling: found.iter().any(|(_, _, p, _)| *p),
            expected: found[0].3.clone(),
        })
    }

    /// The lengths of the format that count the text: a length of two units is one.
    fn text_lengths(&self) -> Vec<&'static str> {
        LENGTHS
            .into_iter()
            .filter(|n| self.listing.has_constraint(n) && !self.listing.value_lengths.contains(n))
            .collect()
    }

    fn on_text(&self, constraint: &str) -> bool {
        self.listing.text_constraints.contains(&constraint)
            || self.text_lengths().contains(&constraint)
    }

    /// The options of the format that writes a spelling out of bounds; none where the refused
    /// write is all there is to ask.
    fn lifted(&self, hub: &Hub, case: &Case, spelling: &Spelling) -> Option<Options> {
        if spelling.past_ceiling
            || spelling
                .broken
                .iter()
                .any(|(bound, set)| !set && bound != "max_length")
        {
            return None;
        }
        let mut less = case.options.clone().unwrap_or_default();
        for (bound, _) in &spelling.broken {
            less.remove(bound);
        }
        if !spelling.broken.iter().any(|(b, _)| b == "max_length") {
            return Some(less);
        }
        let ceiling = hub
            .readme
            .as_ref()?
            .length_ceiling(&case.format, case.options.as_ref())?;
        less.insert("max_length".into(), Value::from(ceiling));
        Some(less)
    }

    fn read_back(
        &self,
        hub: &Hub,
        options: Option<&Options>,
        written: &str,
        fields: &Json,
        out: &mut Vec<String>,
    ) {
        if hub.plant.skip.contains("read back") || self.ask(hub, "read back").is_none() {
            return;
        }
        let made = match (self.make)(options) {
            Made::Format(f) => f,
            _ => {
                out.push("the options of the read back made no format".to_string());
                return;
            }
        };
        let case = Case::default();
        let back = self.value_read(&made, &case, Some(written));
        let mut answer = match &back {
            Some(v) => Answer::Value((self.fields)(v)),
            None => Answer::Absent,
        };
        if let Some(plant) = &hub.plant.answer {
            plant(&self.tallied("read back"), &mut answer);
        }
        match answer {
            Answer::Value(value) if hub.on("the read back") && !same_json(&value, fields) => {
                out.push(format!(
                    "the text written was read back as {}, and not {}",
                    shown(&value),
                    shown(fields)
                ));
            }
            Answer::Value(_) => {}
            other if hub.on("the read back") => {
                out.push(format!("the text written was read back: {}", other.text()))
            }
            _ => {}
        }
    }

    fn judge_written(&self, hub: &Hub, case: &Case, formats: &[F], out: &mut Vec<String>) {
        let Some(made) = formats.first() else {
            return;
        };
        if self.listing.writes_by_text {
            let Some(text) = case.input_str() else {
                return;
            };
            let fields = Value::String(text.to_string());
            let value = match (self.value)(&fields) {
                Ok(value) => value,
                Err(why) => {
                    hub.tally
                        .borrow_mut()
                        .note(&self.tallied(&format!("held by no value: {why}")));
                    return;
                }
            };
            let want = match &case.refused {
                None => Writes::Written(text.to_string()),
                Some(refused) => {
                    let mut expected = read_expected(hub, self, case, refused);
                    expected.index = Index::Free;
                    Writes::Refused(expected)
                }
            };
            self.judge_writes(hub, case, formats, &value, &fields, &want, "", out);
            return;
        }
        let (None, Some(written)) = (&case.refused, &case.written) else {
            return;
        };
        let Some(written) = written.string.clone() else {
            return;
        };
        let Some(value) = self.value_read(made, case, case.input_str()) else {
            return;
        };
        let fields = (self.fields)(&value);
        if self.writes.is_empty() {
            return;
        }
        let Some(spelling) = self.spelling(hub, case) else {
            let want = Writes::Written(written.clone());
            self.judge_writes(hub, case, formats, &value, &fields, &want, "", out);
            self.read_back(hub, case.options.as_ref(), &written, &fields, out);
            return;
        };
        let want = match (&spelling.expected, hub.on("a spelling out of bounds")) {
            (Some(expected), true) => Writes::Refused(expected.clone()),
            _ => Writes::Written(written.clone()),
        };
        self.judge_writes(hub, case, formats, &value, &fields, &want, "", out);
        if spelling.past_ceiling {
            self.ask(hub, "written past the ceiling");
            return;
        }
        let Some(options) = self.lifted(hub, case, &spelling) else {
            return;
        };
        let Some(lifted) = self.made(hub, Some(&options), out) else {
            return;
        };
        let want = Writes::Written(written.clone());
        self.judge_writes(hub, case, &[lifted], &value, &fields, &want, " lifted", out);
        self.read_back(hub, Some(&options), &written, &fields, out);
    }

    /// Whether the constraint a text is refused for is on the value, so that it is read again.
    fn on_value(&self, refused: &Options) -> bool {
        let Some(constraint) = refused.get("constraint").and_then(Json::as_str) else {
            return false;
        };
        if self.listing.two_unit_lengths.contains(&constraint) {
            return !refused.contains_key(COUNT);
        }
        !self.on_text(constraint)
    }

    fn again_options(&self, case: &Case, constraint: &str) -> Options {
        let kept = |option: &str| {
            self.on_text(option)
                && !(self.listing.two_unit_lengths.contains(&option) && option == constraint)
        };
        let mut options = case.options.clone().unwrap_or_default();
        for c in &self.listing.constraints {
            if !kept(c) {
                options.remove(*c);
            }
        }
        (self.read_again)(options)
    }

    fn judge_constraint(&self, hub: &Hub, case: &Case, formats: &[F], out: &mut Vec<String>) {
        let Some(refused) = &case.refused else {
            return;
        };
        if !self.on_value(refused) || case.code_points().is_none() {
            return;
        }
        let constraint = refused
            .get("constraint")
            .and_then(Json::as_str)
            .unwrap_or_default();
        if hub.plant.skip.contains("read again") || self.ask(hub, "read again").is_none() {
            return;
        }
        let options = self.again_options(case, constraint);
        let mut quiet = Vec::new();
        let Some(f) = self.made(hub, Some(&options), &mut quiet) else {
            self.ask(hub, "read again, nothing read");
            return;
        };
        let Some(value) = self.value_read(&f, case, case.input_str()) else {
            self.ask(hub, "read again, nothing read");
            return;
        };
        if hub.plant.skip.contains("write again") {
            return;
        }
        let fields = (self.fields)(&value);
        let expected = self.written_again(hub, case, refused, &value, &fields);
        let want = Writes::Refused(expected);
        self.judge_writes(
            hub,
            case,
            &formats[..1],
            &value,
            &fields,
            &want,
            " again",
            out,
        );
    }

    /// The refusal of a value read again, written under all the case's options.
    fn written_again(
        &self,
        hub: &Hub,
        case: &Case,
        refused: &Options,
        value: &V,
        _fields: &Json,
    ) -> Expected {
        let constraint = refused
            .get("constraint")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let mut bare = case.options.clone().unwrap_or_default();
        for c in &self.listing.constraints {
            bare.remove(*c);
        }
        let ceiling = hub
            .readme
            .as_ref()
            .and_then(|r| r.length_ceiling(&case.format, case.options.as_ref()));
        if let (Some(ceiling), true) = (ceiling, self.listing.has_constraint("max_length")) {
            bare.insert("max_length".into(), Value::from(ceiling));
        }
        let plain = match (self.make)(Some(&(self.read_again)(bare))) {
            Made::Format(f) => Some(f),
            _ => None,
        };
        let spelt = plain.and_then(|f| {
            let entry = self.writes.first()?;
            let mut text = String::new();
            let answer = (entry.call)(&f, value, Target::Text(&mut text))?;
            Some((answer, text))
        });
        if let Some((Err(port), _)) = &spelt {
            if port.said.kind == Kind::Constraint && port.said.name == "max_length" {
                let rule = match (
                    constraint == "max_length",
                    refused.get(COUNT).and_then(Json::as_u64),
                ) {
                    (true, Some(n)) => CountRule::Is(n),
                    _ => CountRule::Free,
                };
                return write_expected(hub, self, case, &constraint_of("max_length"), rule);
            }
        }
        let count = match &spelt {
            Some((Ok(()), text)) => Some(text.chars().count() as u64),
            _ => None,
        };
        let broken = count.and_then(|count| {
            self.text_lengths().into_iter().find(|length| {
                case.option(length)
                    .and_then(Json::as_u64)
                    .is_some_and(|set| breaks(length, set, count))
            })
        });
        if let Some(broken) = broken.filter(|b| *b != constraint) {
            return write_expected(hub, self, case, &constraint_of(broken), CountRule::Free);
        }
        if self.listing.two_unit_lengths.contains(&constraint) {
            let bound = hub
                .readme
                .as_ref()
                .and_then(|r| r.length_bound(&case.format, case.options.as_ref(), constraint))
                .unwrap_or(0);
            let rule = CountRule::Breaks(constraint.to_string(), bound);
            return write_expected(hub, self, case, refused, rule);
        }
        if let Some(broken) = broken {
            return write_expected(hub, self, case, &constraint_of(broken), CountRule::Free);
        }
        write_expected(hub, self, case, refused, count_rule(hub, refused))
    }

    fn judge_value(&self, hub: &Hub, case: &Case, out: &mut Vec<String>) {
        let fields = case.value.clone().unwrap_or(Value::Null);
        let value = match (self.value)(&fields) {
            Ok(value) => value,
            Err(why) => {
                hub.tally
                    .borrow_mut()
                    .note(&self.tallied(&format!("held by no value: {why}")));
                return;
            }
        };
        let want = match (&case.refused, &case.written) {
            (Some(refused), _) => Writes::Refused(write_expected(
                hub,
                self,
                case,
                refused,
                count_rule(hub, refused),
            )),
            (None, Some(written)) => Writes::Written(written.string.clone().unwrap_or_default()),
            (None, None) => return,
        };
        let formats = self.asked(hub, case, out);
        if formats.is_empty() {
            return;
        }
        if self.writes.is_empty() {
            out.push(format!("no write of {} is asked of the value", self.name));
        }
        self.judge_writes(hub, case, &formats, &value, &fields, &want, "", out);
    }

    fn judge_text(&self, hub: &Hub, case: &Case, out: &mut Vec<String>) {
        let formats = self.asked(hub, case, out);
        if formats.is_empty() {
            return;
        }
        let want = match (&case.refused, &case.accepted) {
            (Some(refused), _) => Want::Refused(read_expected(hub, self, case, refused)),
            (None, Some(accepted)) => Want::Accepted(accepted.clone()),
            (None, None) => return,
        };
        let takes: BTreeSet<Takes> = self.reads.iter().map(|e| e.takes).collect();
        let forms = forms::forms_of(
            hub,
            case.input_str(),
            case.octets.as_deref(),
            &takes,
            &self.around,
        );
        for form in &forms {
            for (at, f) in formats.iter().enumerate() {
                for entry in &self.reads {
                    if entry.takes != form.takes || (form.ranged && !entry.ranged) {
                        continue;
                    }
                    if entry.standard_only && (case.options.is_some() || at > 0) {
                        continue;
                    }
                    self.judge_read(hub, case, entry, form, f, &want, out);
                }
            }
        }
        self.judge_write_text(hub, case, &formats, out);
        self.judge_written(hub, case, &formats, out);
        self.judge_constraint(hub, case, &formats, out);
    }

    /// What the making of a format asks, as `made` asks it, and the format made.
    fn make_chain(&self, options: Option<&Options>, out: &mut BTreeMap<String, u64>) -> Option<F> {
        *out.entry(self.tallied("make")).or_default() += 1;
        match (self.make)(options) {
            Made::Format(f) => {
                if self.rebuilt.is_some() {
                    *out.entry(self.tallied("rebuilt from its accessors"))
                        .or_default() += 1;
                }
                Some(f)
            }
            Made::Unstated(why) => {
                let name = self.tallied(&format!("held by no format: {why}"));
                *out.entry(name).or_default() += 1;
                None
            }
            Made::Refused(_) => None,
        }
    }

    fn required_writes(
        &self,
        value: &V,
        again: &str,
        times: u64,
        plain: bool,
        out: &mut BTreeMap<String, u64>,
    ) {
        for entry in &self.writes {
            if entry.standard_only && !plain {
                continue;
            }
            let times = if entry.standard_only { 1 } else { times };
            let declined = entry.of == super::adapter::Of::Parts && !parts_made(entry, value);
            for (sink, _, _) in SINKS {
                let name = if declined {
                    self.tallied(&format!("declined by {}{again}", entry.name))
                } else {
                    self.tallied(&format!("{}({sink}){again}", entry.name))
                };
                *out.entry(name).or_default() += times;
            }
            if let (Some((name, _)), false) = (&entry.check, declined) {
                *out.entry(self.tallied(&format!("{name}{again}")))
                    .or_default() += times;
            }
        }
    }
}

/// Whether an entry by parts makes its parts of a value, asking nothing of the library.
fn parts_made<F, V>(entry: &WriteEntry<F, V>, value: &V) -> bool {
    entry.made.as_ref().is_none_or(|made| made(value))
}

fn constraint_of(name: &str) -> Options {
    let mut refused = Options::new();
    refused.insert("constraint".into(), Value::String(name.to_string()));
    refused
}

fn entry_gives<F, V>(entry: &ReadEntry<F, V>) -> Gives {
    entry.gives
}

/// A spelling out of bounds.
struct Spelling {
    broken: Vec<(String, bool)>,
    past_ceiling: bool,
    expected: Option<Expected>,
}

/// A write into a sink of a kind, holding what the surroundings hold before it, with room or
/// none: what it did, or none where the adapter declined to ask it.
fn write_into(
    hub: &Hub,
    octets: bool,
    room: bool,
    call: impl FnOnce(Target<'_>) -> Option<Result<(), Port>>,
) -> Option<Wrote> {
    if octets {
        let mut sink: Vec<u8> = hub.around.before_octets.clone();
        if room {
            sink.reserve(64);
        } else {
            sink.shrink_to_fit();
        }
        let before = sink.clone();
        let capacity = sink.capacity();
        let answer = call(Target::Octets(&mut sink))?;
        Some(Wrote {
            before,
            capacity: (capacity, sink.capacity()),
            after: sink,
            answer,
        })
    } else {
        let mut sink: String = hub.around.before.clone();
        if room {
            sink.reserve(64);
        } else {
            sink.shrink_to_fit();
        }
        let before = sink.as_bytes().to_vec();
        let capacity = sink.capacity();
        let answer = call(Target::Text(&mut sink))?;
        Some(Wrote {
            before,
            capacity: (capacity, sink.capacity()),
            after: sink.into_bytes(),
            answer,
        })
    }
}

/// Where the answers of one write into each sink part.
fn alike(answers: &[(&str, Wrote)]) -> Option<String> {
    let first = answers.first()?;
    let appended = |w: &Wrote| w.after[w.before.len().min(w.after.len())..].to_vec();
    for other in &answers[1..] {
        let same = match (&first.1.answer, &other.1.answer) {
            (Ok(()), Ok(())) => appended(&first.1) == appended(&other.1),
            (Err(a), Err(b)) => a.said == b.said && a.type_name == b.type_name,
            _ => false,
        };
        if !same {
            return Some(format!(
                "the sinks {} and {} answer otherwise",
                first.0, other.0
            ));
        }
    }
    None
}

impl<F: Copy + PartialEq + Debug + 'static, V: 'static> Asks for Format<F, V> {
    fn name(&self) -> &'static str {
        self.name
    }

    fn listing(&self) -> &Listing {
        &self.listing
    }

    fn type_name(&self) -> &'static str {
        std::any::type_name::<F>()
    }

    fn writer_limits(&self) -> &[(&'static str, &'static str)] {
        &self.writer_limits
    }

    fn refusals(&self) -> &[Refusal] {
        &self.refusals
    }

    fn judge(&self, hub: &Hub, case: &Case) -> Vec<String> {
        let mut out = Vec::new();
        if case.octets.is_some() && !self.reads.iter().any(|e| e.takes == Takes::Octets) {
            out.push(format!(
                "{} reads no octets, and the case is of octets",
                self.name
            ));
        }
        if case.options_refused() {
            self.judge_options_refused(hub, case, &mut out);
        } else if case.value.is_some() {
            self.judge_value(hub, case, &mut out);
        } else if !self.listing.reads_text {
            let _ = self.asked(hub, case, &mut out);
        } else if case.input.as_ref().is_some_and(|t| t.lone()) {
            out.push(format!(
                "{} is asked a text that holds a lone surrogate, which no &str holds",
                self.name
            ));
        } else {
            self.judge_text(hub, case, &mut out);
        }
        if let Some(more) = self.more {
            let (faults, names) = more(case);
            for name in names {
                self.ask(hub, &name);
            }
            out.extend(faults);
        }
        out
    }

    fn required(&self, hub: &Hub, case: &Case) -> BTreeMap<String, u64> {
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        let add = |out: &mut BTreeMap<String, u64>, name: String, times: u64| {
            *out.entry(name).or_default() += times;
        };
        if let Some(more) = self.more {
            for name in more(case).1 {
                add(&mut out, self.tallied(&name), 1);
            }
        }
        if case.options_refused() {
            add(&mut out, self.tallied("make"), 1);
            if let Made::Unstated(why) = (self.make)(case.options.as_ref()) {
                add(
                    &mut out,
                    self.tallied(&format!("held by no format: {why}")),
                    1,
                );
            }
            return out;
        }
        let value = match &case.value {
            Some(value) => match (self.value)(value) {
                Err(why) => {
                    add(
                        &mut out,
                        self.tallied(&format!("held by no value: {why}")),
                        1,
                    );
                    return out;
                }
                Ok(value) => Some(value),
            },
            None => None,
        };
        let lone = case.input.as_ref().is_some_and(|t| t.lone());
        if value.is_none() && self.listing.reads_text && lone {
            return out;
        }
        let Some(made) = self.make_chain(case.options.as_ref(), &mut out) else {
            return out;
        };
        let plain = case.options.is_none();
        let times = match (&case.options, &self.standard) {
            (None, Some((name, _))) => {
                add(&mut out, self.tallied(name), 1);
                2
            }
            _ => 1,
        };
        if let Some(value) = &value {
            self.required_writes(value, "", times, plain, &mut out);
            return out;
        }
        if !self.listing.reads_text {
            return out;
        }
        let takes: BTreeSet<Takes> = self.reads.iter().map(|e| e.takes).collect();
        let forms = forms::forms_of(
            hub,
            case.input_str(),
            case.octets.as_deref(),
            &takes,
            &self.around,
        );
        for form in &forms {
            for entry in &self.reads {
                if entry.takes != form.takes || (form.ranged && !entry.ranged) {
                    continue;
                }
                if entry.standard_only && !plain {
                    continue;
                }
                let times = if entry.standard_only { 1 } else { times };
                add(
                    &mut out,
                    self.tallied(&format!("{}({})", entry.name, form.name)),
                    times,
                );
            }
        }
        if let (Some(entry), Some(_)) = (&self.write_text, case.input_str()) {
            for (ranged, form) in [(false, "a str"), (true, "a range of a str")] {
                if ranged && !entry.ranged {
                    continue;
                }
                for (sink, _, _) in SINKS {
                    add(
                        &mut out,
                        self.tallied(&format!("{}({form}, {sink})", entry.name)),
                        times,
                    );
                }
                if let Some((name, _)) = entry.check {
                    if !ranged || entry.check_ranged {
                        add(&mut out, self.tallied(&format!("{name}({form})")), times);
                    }
                }
            }
        }
        let written = case.written.as_ref().and_then(|w| w.string.as_ref());
        if self.listing.writes_by_text {
            if let Some(text) = case.input_str() {
                match (self.value)(&Value::String(text.to_string())) {
                    Ok(value) => self.required_writes(&value, "", times, plain, &mut out),
                    Err(why) => add(
                        &mut out,
                        self.tallied(&format!("held by no value: {why}")),
                        1,
                    ),
                }
            }
        } else if let (None, Some(_), Some(_)) = (&case.refused, written, &case.accepted) {
            let read = self.value_read(&made, case, case.input_str());
            if let (Some(value), false) = (read, self.writes.is_empty()) {
                self.required_writes(&value, "", times, plain, &mut out);
                match self.spelling(hub, case) {
                    None => add(&mut out, self.tallied("read back"), 1),
                    Some(spelling) if spelling.past_ceiling => {
                        add(&mut out, self.tallied("written past the ceiling"), 1)
                    }
                    Some(spelling) => {
                        if let Some(options) = self.lifted(hub, case, &spelling) {
                            if self.make_chain(Some(&options), &mut out).is_some() {
                                self.required_writes(&value, " lifted", 1, false, &mut out);
                                add(&mut out, self.tallied("read back"), 1);
                            }
                        }
                    }
                }
            }
        }
        if let (Some(refused), Some(_)) = (&case.refused, case.code_points()) {
            if self.on_value(refused) {
                add(&mut out, self.tallied("read again"), 1);
                let constraint = refused
                    .get("constraint")
                    .and_then(Json::as_str)
                    .unwrap_or_default();
                let options = self.again_options(case, constraint);
                let again = self
                    .make_chain(Some(&options), &mut out)
                    .and_then(|f| self.value_read(&f, case, case.input_str()));
                match again {
                    None => add(&mut out, self.tallied("read again, nothing read"), 1),
                    Some(value) => self.required_writes(&value, " again", 1, false, &mut out),
                }
            }
        }
        out
    }

    fn members(&self) -> (BTreeSet<&'static str>, Vec<(&'static str, &'static str)>) {
        let mut names: BTreeSet<&'static str> = self
            .reads
            .iter()
            .filter(|e| !e.standard_only)
            .map(|e| e.name)
            .collect();
        for entry in self.writes.iter().filter(|e| !e.standard_only) {
            names.insert(entry.name);
            if let Some((check, _)) = &entry.check {
                names.insert(check);
            }
        }
        if let Some(entry) = &self.write_text {
            names.insert(entry.name);
            if let Some((check, _)) = entry.check {
                names.insert(check);
            }
        }
        (names, self.unasked.clone())
    }

    fn asked_types(&self) -> Vec<&'static str> {
        let mut out = vec![std::any::type_name::<F>(), std::any::type_name::<V>()];
        out.extend(self.reaches.iter().copied());
        out
    }

    fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for entry in &self.reads {
            if !entry.ranged {
                out.push(format!(
                    "NOT HELD: {}: {} is asked of no slice of a larger text",
                    self.name, entry.name
                ));
            }
        }
        if self.limit_bound.is_some() {
            out.push(format!(
                "NOT HELD: {}: the bound of a limit's refusal is the adapter's statement where \
                 it gives one, as the port's answer, in place of the README's figure",
                self.name
            ));
        }
        for (name, figure) in &self.default_figures {
            out.push(format!(
                "NOT HELD: {}: the default of {name}, {figure}, is the adapter's statement",
                self.name
            ));
        }
        if !self.partial.is_empty() {
            out.push(format!(
                "{}: a value read is held without {} where the case states none",
                self.name,
                self.partial.join(", ")
            ));
        }
        if self.write_text.is_none() {
            out.push(format!("{}: has no write of a text", self.name));
        }
        if !self.reads.iter().any(|e| e.takes == Takes::Octets) {
            out.push(format!("{}: reads no octets", self.name));
        }
        if self.rebuilt.is_none() {
            out.push(format!(
                "NOT HELD: {}: no format is held == to one built from its accessors, which the \
                 adapter states it has not",
                self.name
            ));
        }
        for (member, why) in &self.unasked {
            out.push(format!("{}: {member} is not asked: {why}", self.name));
        }
        out
    }
}
