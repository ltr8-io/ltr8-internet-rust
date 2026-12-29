//! A refusal holds nothing of the input: in its `Display`, its `Debug` (`{:?}` and `{:#?}`), and
//! so in every field, since the reader holds each error type's `Debug` derived (`surface`), and a
//! derived `Debug` writes every field; and no `source()`.
//!
//! What is looked for: each character of the input outside printable ASCII, as itself and as its
//! escapes (`\u{e9}`, `\u00e9`); each whole text of three code points or more, as itself and as
//! its escapes; each run of three octets of the input, as base16 in either case, as `\x..` escapes
//! and as the decimal list `Debug` of a slice writes. A figure the refusal carries is exempt where
//! a whole text equals it, and nothing else is.
//!
//! The crate's own wording is told from the input by reading the text again with its ASCII digits
//! and letters moved to the next of their kind, but the one the refusal points at: where the
//! refusal is the same, of kind, name, index, count and bound, its words must be the same too,
//! and the words are then the crate's own, the input's ASCII among them. Where no such read gives
//! the same refusal, the ASCII runs of that input are held by no read, and the run counts them.

use std::collections::BTreeSet;
use std::fmt::{self, Write};

use super::adapter::Port;
use super::json::{self, Json};
use super::suite::{Case, Hub};

/// What the caller gave that a refusal must not hold.
pub struct Source {
    pub texts: Vec<(String, &'static str)>,
    pub octets: Vec<Vec<u8>>,
    /// The octets read, which a read again alters, and the octet the refusal points at.
    pub alterable: Option<(Vec<u8>, Option<usize>)>,
}

impl Source {
    /// The source of a read of a form of a case.
    pub fn of_read(case: &Case, form: &super::forms::Form) -> Source {
        let read = form.buffer[form.start..form.end].to_vec();
        let mut texts = Vec::new();
        if let Ok(text) = std::str::from_utf8(&read) {
            texts.push((text.to_string(), "the text read"));
        }
        let at = case.refused_u64("index").map(|i| i as usize).and_then(|i| {
            match (case.input_str(), &case.octets) {
                (Some(text), _) => super::forms::octet_of_code_point(text, i),
                (None, Some(_)) => Some(i),
                _ => None,
            }
        });
        Source {
            texts,
            octets: vec![read.clone()],
            alterable: Some((read, at)),
        }
    }

    /// The source of a write of a case's value: each string it holds.
    pub fn of_write(case: &Case) -> Source {
        let mut texts = Vec::new();
        if let Some(value) = &case.value {
            strings_of(value, &mut texts);
        }
        let octets = texts
            .iter()
            .map(|t: &String| t.as_bytes().to_vec())
            .collect();
        Source {
            texts: texts
                .into_iter()
                .map(|t| (t, "a string of the value"))
                .collect(),
            octets,
            alterable: None,
        }
    }

    /// The source of a write of a text.
    pub fn of_text(text: &str) -> Source {
        Source {
            texts: vec![(text.to_string(), "the text written")],
            octets: vec![text.as_bytes().to_vec()],
            alterable: None,
        }
    }
}

fn strings_of(value: &Json, out: &mut Vec<String>) {
    match value {
        Json::String(s) => out.push(s.clone()),
        Json::Array(items) => items.iter().for_each(|v| strings_of(v, out)),
        Json::Object(map) => map.values().for_each(|v| strings_of(v, out)),
        _ => {}
    }
}

/// A byte moved to its partner of its kind: a digit to the other of its pair, `0` and `1`, `2`
/// and `3`, and on, so that a figure keeps its size; a letter to the next, in its case.
pub fn moved(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b'0' + ((b - b'0') ^ 1),
        b'z' => b'a',
        b'Z' => b'A',
        _ if b.is_ascii_alphabetic() => b + 1,
        _ => b,
    }
}

/// The alterations of octets tried in turn, each keeping the run of ASCII digits and letters that
/// `at` stands in: the last digit of each other run of digits moved down by one, or up from `0`;
/// moved up by one, or down from `9`; every other digit moved to its partner, those after `at`,
/// those before it; the letters moved; both; and the last octet alone. A read that judges a field
/// by its value is given others of a like value, so that it refuses as it did.
pub fn alterations(octets: &[u8], at: Option<usize>) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let alnum = |i: usize| octets.get(i).is_some_and(|b| b.is_ascii_alphanumeric());
    let (kept_from, kept_to) = match at {
        Some(at) if alnum(at) => {
            let mut from = at;
            while from > 0 && alnum(from - 1) {
                from -= 1;
            }
            let mut to = at;
            while alnum(to) {
                to += 1;
            }
            (from, to)
        }
        Some(at) => (at, at + 1),
        None => (usize::MAX, usize::MAX),
    };
    let at_ = at.unwrap_or(usize::MAX);
    let last_digit =
        |i: usize| octets[i].is_ascii_digit() && !octets.get(i + 1).is_some_and(u8::is_ascii_digit);
    for run in [true, false] {
        let kept = |i: usize| {
            if run {
                (kept_from..kept_to).contains(&i)
            } else {
                i == at_
            }
        };
        let mut push = |moves: &dyn Fn(usize, u8) -> Option<u8>| {
            let altered: Vec<u8> = octets
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    if kept(i) {
                        *b
                    } else {
                        moves(i, *b).unwrap_or(*b)
                    }
                })
                .collect();
            if altered != octets && !out.contains(&altered) {
                out.push(altered);
            }
        };
        push(&|i, b| last_digit(i).then(|| if b > b'0' { b - 1 } else { b + 1 }));
        push(&|i, b| last_digit(i).then(|| if b < b'9' { b + 1 } else { b - 1 }));
        push(&|_, b| b.is_ascii_digit().then(|| moved(b)));
        if let Some(at) = at {
            push(&|i, b| (i > at && b.is_ascii_digit()).then(|| moved(b)));
            push(&|i, b| (i < at && b.is_ascii_digit()).then(|| moved(b)));
        }
        push(&|_, b| b.is_ascii_alphabetic().then(|| moved(b)));
        push(&|_, b| b.is_ascii_alphanumeric().then(|| moved(b)));
        let last = octets.len().saturating_sub(1);
        push(&|i, b| (i == last && b.is_ascii_alphanumeric()).then(|| moved(b)));
    }
    out
}

/// Each item spelt into one string.
fn spelt<T>(
    items: impl Iterator<Item = T>,
    spell: impl Fn(&mut String, T) -> fmt::Result,
) -> String {
    let mut out = String::new();
    for item in items {
        let _ = spell(&mut out, item);
    }
    out
}

fn words_of(port: &Port) -> [(&'static str, &str); 3] {
    [
        ("its message", port.display.as_str()),
        ("its Debug", port.debug.as_str()),
        ("its pretty Debug", port.pretty.as_str()),
    ]
}

/// What a refusal holds of the input, each a fault. `again` reads altered octets with the same
/// entry, where the refusal is of a read.
pub fn leak_faults(
    hub: &Hub,
    case: &Case,
    port: &Port,
    source: &Source,
    again: Option<&dyn Fn(&str) -> Option<Port>>,
) -> Vec<String> {
    let mut faults: Vec<String> = Vec::new();
    if port.type_name == "planted" || !hub.on("a refusal holds nothing of the input") {
        return faults;
    }
    let mut invariant = false;
    if let (Some(again), Some((octets, at))) = (again, &source.alterable) {
        let tried = alterations(octets, *at);
        let kind = if tried.is_empty() {
            "nothing to alter"
        } else {
            "held by an altered read"
        };
        for altered in tried {
            let Ok(text) = std::str::from_utf8(&altered) else {
                continue;
            };
            let Some(other) = again(text) else {
                continue;
            };
            if other.figures() != port.figures() {
                continue;
            }
            let same = words_of(&other)
                .iter()
                .zip(words_of(port).iter())
                .all(|(a, b)| a.1 == b.1);
            if hub.on("the words are the crate's own") && !same {
                faults.push(
                    "refusal changes its words with the text where the refusal does not"
                        .to_string(),
                );
            }
            invariant = same;
            break;
        }
        let kind = if invariant || kind == "nothing to alter" {
            kind
        } else {
            "held by no altered read"
        };
        hub.tally
            .borrow_mut()
            .note(&format!("{}: {kind}", case.format));
        invariant = invariant || kind == "nothing to alter";
    }
    let stated = json::json_text(
        &Json::Object(case.options.clone().unwrap_or_default()),
        json::Order::Sorted,
    );
    let mut figures: BTreeSet<String> = BTreeSet::new();
    if let Some(count) = port.said.count {
        figures.insert(count.to_string());
    }
    match &port.said.bound {
        Some(Json::String(s)) => {
            figures.insert(s.clone());
        }
        Some(other) => {
            figures.insert(other.to_string());
        }
        None => {}
    }
    for figure in port.said.figures.values() {
        match figure {
            Json::String(s) => figures.insert(s.clone()),
            other => figures.insert(other.to_string()),
        };
    }
    for (what, words) in words_of(port) {
        let mut said = |fault: String| {
            let fault = format!("refusal: {what} {fault}");
            if !faults.contains(&fault) {
                faults.push(fault);
            }
        };
        'characters: for (text, _) in &source.texts {
            for c in text.chars() {
                if (' '..='~').contains(&c) {
                    continue;
                }
                let mut forms = vec![
                    c.to_string(),
                    c.escape_debug().to_string(),
                    c.escape_unicode().to_string(),
                ];
                let mut units = [0u16; 2];
                let utf16 = spelt(c.encode_utf16(&mut units).iter(), |s, u| {
                    write!(s, "\\u{u:04x}")
                });
                forms.push(utf16);
                if c == '\n' && what == "its pretty Debug" {
                    forms.remove(0);
                }
                let held = forms.iter().any(|f| words.contains(f.as_str()));
                if held && !stated.contains(&c.to_string()) {
                    said("holds a character of the input outside printable ASCII".to_string());
                    break 'characters;
                }
            }
        }
        for (text, as_) in &source.texts {
            if text.chars().count() < 3 || figures.contains(text) || invariant {
                continue;
            }
            let forms = [
                text.clone(),
                text.escape_debug().to_string(),
                text.escape_default().to_string(),
            ];
            if forms.iter().any(|f| words.contains(f.as_str())) && !stated.contains(text.as_str()) {
                said(format!("holds {as_}"));
            }
        }
        'octets: for octets in &source.octets {
            for window in octets.windows(3) {
                if window.iter().all(|b| (0x20..=0x7E).contains(b)) {
                    continue;
                }
                let lower = spelt(window.iter(), |s, b| write!(s, "{b:02x}"));
                let upper = spelt(window.iter(), |s, b| write!(s, "{b:02X}"));
                let spaced: String = window
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let escaped = spelt(window.iter(), |s, b| write!(s, "\\x{b:02x}"));
                let escaped_upper = spelt(window.iter(), |s, b| write!(s, "\\x{b:02X}"));
                let ascii: String = window.escape_ascii().to_string();
                let decimal = window
                    .iter()
                    .map(|b| b.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let held = [lower, upper, spaced, escaped, escaped_upper, ascii, decimal]
                    .iter()
                    .any(|f| words.contains(f.as_str()));
                if held {
                    said("holds the octets of the input, spelt".to_string());
                    break 'octets;
                }
            }
        }
    }
    faults
}
