//! A made-up hub, and the adapter of a made-up port of a library of no formats (`made_up/lib.rs`),
//! for the reader's own tests: a library of functions alone fits the reader, its README of no
//! formats and no limit is read, and an index the port counts in UTF-16 units is mapped to the
//! hub's code points. The hub is written to a directory of the test's own and committed there.

use std::fs;
use std::path::Path;

use serde_json::{Value, json};

use super::adapter::{
    Adapter, Counts, Kind, Listing, Made, Options, Pin, PortError, Refusal, Said, Section, Sure,
    Unit, boolean_shape, integer_shape, text_shape,
};
use super::json::{Json, file_text};
use super::judge::{Asks, Format};
use super::made_up_lib::{Reason, TextError, digit_free, letters, letters_more_than, utf8_text};
use super::tool::{TempDir, git};
use crate::asks;

/// The made-up hub's README: the contract's place held by its markers, a library of four
/// functions, no limit, no writer's reason and no writer's option.
pub const README: &str = "# The conformance suite

This directory is the conformance suite of a made-up library of functions alone, for the tests of
the shared reader.

The cases are written to version 3 of the case format.

## The limits

No refusal of this library is a limit.

<!-- common: begin -->
## The contract

The contract every hub's suite shares stands here, which the reader does not read.
<!-- common: end -->

## The formats

| Format | The question | Reads | `accepted` |
|---|---|---|---|
| `letters` | How many ASCII letters a text holds | a text | an integer |
| `letters-more-than` | Whether a text holds more than `max` letters | a text | `true` or `false` |
| `utf8-text` | The text octets encode, where they are UTF-8 | octets | the text; or refused |
| `digit-free` | The text, where it holds no ASCII digit | a text | the text; or refused |

## The reasons

| Reason | Format | What is wrong | `index` |
|---|---|---|---|
| `INVALID_START` | `utf8-text` | an octet begins no sequence | that octet |
| `TRUNCATED` | `utf8-text` | the octets end inside a sequence | the sequence's first octet |
| `DIGIT` | `digit-free` | a digit, where the text is to hold none | that character |

## The options

| Option | Format | What it holds |
|---|---|---|
| `max` | `letters-more-than` | the limit, an integer, those below 0 among them |

## The writer's reasons

No format of this library has a writer's reason.

## The writer's options

No option of this library is a writer's.

## The capabilities

| Capability | Cases it marks | A port lacks it where |
|---|---:|---|
| `octets` | 2 | its reads take no octets |
| `write_reasons` | 0 | its write's refusal carries no reason as data |
| `count` | 0 | its refusal for a length carries no count |

## The families

| Family | Cases | What it aims at |
|---|---:|---|
| [`counts`](counts.json) | 5 | Letters counted, and a limit passed or not |
| [`refusals`](refusals.json) | 5 | Octets that are not UTF-8, and a digit where none belongs |
| Total | 10 | |
";

/// The name of the pin's line in the made-up port's script.
pub const PIN_NAME: &str = "MADE_UP_PIN";

/// The families of the made-up hub, each its name, what it is about, and its cases.
pub fn families() -> Vec<(&'static str, &'static str, Vec<Json>)> {
    vec![
        (
            "counts",
            "Letters counted, and a limit passed or not.",
            vec![
                json!({"id": "counts.letters.1", "format": "letters", "input": "ab1c",
                    "accepted": 3}),
                json!({"id": "counts.letters.2", "format": "letters",
                    "input": "\u{1F600}xy", "accepted": 2}),
                json!({"id": "counts.letters-more-than.1", "format": "letters-more-than",
                    "options": {"max": 2}, "input": "abc", "accepted": true}),
                json!({"id": "counts.letters-more-than.2", "format": "letters-more-than",
                    "options": {"max": -1}, "input": "", "accepted": true}),
                json!({"id": "counts.letters-more-than.3", "format": "letters-more-than",
                    "options": {"max": 3}, "input": "abc", "accepted": false}),
            ],
        ),
        (
            "refusals",
            "Octets that are not UTF-8, and a digit where none belongs.",
            vec![
                json!({"id": "refusals.utf8-text.1", "format": "utf8-text", "octets": "80",
                    "refused": {"reason": "INVALID_START", "index": 0}}),
                json!({"id": "refusals.utf8-text.2", "format": "utf8-text", "octets": "61e282",
                    "refused": {"reason": "TRUNCATED", "index": 1}}),
                json!({"id": "refusals.utf8-text.3", "format": "utf8-text", "input": "ab",
                    "accepted": "ab"}),
                json!({"id": "refusals.digit-free.1", "format": "digit-free",
                    "input": "\u{1F600}a7", "refused": {"reason": "DIGIT", "index": 2}}),
                json!({"id": "refusals.digit-free.2", "format": "digit-free", "input": "ab",
                    "accepted": "ab"}),
            ],
        ),
    ]
}

/// A made-up hub written and committed in a directory of its own, with the made-up port's
/// script that pins its commit; `readme` in place of the README, where given.
pub struct MadeUpHub {
    pub dir: TempDir,
    pub script: String,
}

impl MadeUpHub {
    pub fn new(readme: Option<&str>) -> MadeUpHub {
        let dir = TempDir::new("made-up-hub");
        let cases = dir.path.join("hub/conformance/cases");
        fs::create_dir_all(&cases).expect("the cases' directory");
        fs::write(cases.join("README.md"), readme.unwrap_or(README)).expect("the README");
        for (name, about, family) in families() {
            fs::write(
                cases.join(format!("{name}.json")),
                file_text(name, about, &family),
            )
            .expect("a family");
        }
        let hub = dir.path.join("hub");
        git(&hub, &["init", "-q"]).expect("a repository");
        git(&hub, &["add", "-A"]).expect("the files added");
        git(&hub, &["commit", "-q", "-m", "the made-up hub"]).expect("a commit");
        let commit = git(&hub, &["rev-parse", "HEAD"]).expect("the commit");
        let script = dir.path.join("fetch.sh");
        fs::write(&script, format!("#!/bin/sh\n{PIN_NAME}=\"{commit}\"\n")).expect("the script");
        MadeUpHub {
            script: script.to_string_lossy().into_owned(),
            dir,
        }
    }

    pub fn root(&self) -> std::path::PathBuf {
        self.dir.path.join("hub")
    }
}

impl PortError for TextError {
    fn said(&self) -> Said {
        match *self {
            TextError::Syntax { reason, index } => {
                let name = match reason {
                    Reason::InvalidStart => "INVALID_START",
                    Reason::Truncated => "TRUNCATED",
                    Reason::Digit => "DIGIT",
                };
                Said::new(Kind::Syntax, name).index(index)
            }
        }
    }
}

/// The options of a case as the made-up library's functions take them: no format of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    pub max: Option<i64>,
}

fn made(options: Option<&Options>) -> Made<Asked> {
    let max = options.and_then(|o| o.get("max")).and_then(Value::as_i64);
    Made::Format(Asked { max })
}

fn listing(options: &[(&'static str, super::adapter::Shape)], reasons: &[&'static str]) -> Listing {
    Listing {
        options: options.to_vec(),
        reasons: reasons.iter().map(|r| (*r, true)).collect(),
        reads_text: true,
        ..Listing::default()
    }
}

fn count_of(value: &Json) -> Result<u64, &'static str> {
    value.as_u64().ok_or("no count")
}

fn whether_of(value: &Json) -> Result<bool, &'static str> {
    value.as_bool().ok_or("no boolean")
}

fn text_of(value: &Json) -> Result<String, &'static str> {
    value.as_str().map(str::to_string).ok_or("no text")
}

fn count_fields(v: &u64) -> Json {
    json!(v)
}

fn whether_fields(v: &bool) -> Json {
    json!(v)
}

fn text_fields(v: &String) -> Json {
    json!(v)
}

fn refusals() -> Vec<Refusal> {
    vec![Refusal {
        kind: Kind::Syntax,
        type_name: "TextError",
        variant: "Syntax",
        names: &[],
    }]
}

fn letters_format() -> Box<dyn Asks> {
    let mut l = listing(&[], &[]);
    l.value = Some(integer_shape);
    let mut f = Format::new("letters", l, made, count_of, count_fields);
    f.reads
        .push(asks!(read_str, count_fields => |f, t| letters(t).sure()));
    Box::new(f)
}

fn letters_more_than_format() -> Box<dyn Asks> {
    let mut l = listing(&[("max", integer_shape)], &[]);
    l.value = Some(boolean_shape);
    let mut f = Format::new("letters-more-than", l, made, whether_of, whether_fields);
    f.reads.push(
        asks!(read_str, whether_fields => |f, t| letters_more_than(t, f.max.unwrap_or(0))
        .sure()),
    );
    Box::new(f)
}

fn utf8_text_format() -> Box<dyn Asks> {
    let mut l = listing(&[], &["INVALID_START", "TRUNCATED"]);
    l.value = Some(text_shape);
    let mut f = Format::new("utf8-text", l, made, text_of, text_fields);
    f.reads
        .push(asks!(read_octets, text_fields => |f, t| utf8_text(t).map(str::to_string)));
    f.refusals = refusals();
    f.reaches = vec!["Reason"];
    Box::new(f)
}

fn digit_free_format(unit: Unit) -> Box<dyn Asks> {
    let mut l = listing(&[], &["DIGIT"]);
    l.value = Some(text_shape);
    let mut f = Format::new("digit-free", l, made, text_of, text_fields);
    let read = asks!(read_str, text_fields => |f, t| digit_free(t).map(str::to_string));
    f.reads.push(read.counting(unit));
    f.refusals = refusals();
    f.reaches = vec!["Reason"];
    Box::new(f)
}

/// The figures of a run of the made-up hub.
pub const COUNTS: Counts = Counts {
    run: 10,
    skipped: &[],
    asked: &[
        (
            "digit-free: digit_free(a range of a str in its own characters)",
            2,
        ),
        ("digit-free: digit_free(a range of a str)", 2),
        ("digit-free: digit_free(str)", 2),
        ("digit-free: held by an altered read", 3),
        ("digit-free: make", 2),
        (
            "letters-more-than: letters_more_than(a range of a str in its own characters)",
            2,
        ),
        ("letters-more-than: letters_more_than(a range of a str)", 3),
        ("letters-more-than: letters_more_than(str)", 3),
        ("letters-more-than: make", 3),
        (
            "letters: letters(a range of a str in its own characters)",
            2,
        ),
        ("letters: letters(a range of a str)", 2),
        ("letters: letters(str)", 2),
        ("letters: make", 2),
        ("utf8-text: held by no altered read", 3),
        ("utf8-text: make", 3),
        ("utf8-text: nothing to alter", 3),
        (
            "utf8-text: utf8_text(a range of octets in its own characters)",
            3,
        ),
        ("utf8-text: utf8_text(a range of octets)", 3),
        ("utf8-text: utf8_text(octets)", 3),
    ],
};

/// The made-up port's adapter, of the hub's checkout at `hub`; its index of `digit-free`
/// counted in `unit`, which the library counts in UTF-16 units.
pub fn adapter(hub: &MadeUpHub, unit: Unit) -> Adapter {
    let script: &'static str = Box::leak(hub.script.clone().into_boxed_str());
    Adapter {
        hub: "made-up-hub",
        source: &["tests/reader/made_up"],
        crate_name: "hub::reader::made_up_lib",
        variable: "THE_MADE_UP_HUB",
        pin: Pin {
            script,
            name: PIN_NAME,
        },
        formats: vec![
            letters_format(),
            letters_more_than_format(),
            utf8_text_format(),
            digit_free_format(unit),
        ],
        declared: vec![],
        own: vec![],
        sections: vec![
            (
                "The formats",
                Section::Nothing("its table names the four functions, each a format here"),
            ),
            (
                "The reasons",
                Section::Nothing("its table is read as a table of names"),
            ),
            (
                "The options",
                Section::Nothing("its table is read as a table of names"),
            ),
        ],
        differences: vec![],
        counts: COUNTS,
        untabled: vec![],
        uncased: vec![],
        set_aside: vec![],
        debug_by_hand: vec![],
        port_tests: vec![],
    }
}

/// Whether a path is of the made-up library's source, which names the made-up hub alone.
pub fn is_made_up(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "made_up")
}
