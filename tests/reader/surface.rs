//! The library's public surface, read from its source, since Rust has no reflection: the items its
//! root exports, the public functions and constants of each format's type, and whether each error
//! type's `Debug` is derived. The names the adapter's entries record are held to it both ways.
//!
//! The source is read as text, its comments and literals blanked first: an `impl` block of a
//! type gives its `pub fn` and `pub const` items, and a macro invoked inside it gives those of the
//! macro's body; a macro invoked at the top of a module gives the `impl $name` blocks of its body
//! to the type its invocation binds to `$name`, by the order of the matcher's `$name:ident`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::adapter::short_type;
use super::suite::Hub;

/// The source of a crate: each file under its roots.
pub fn sources(roots: &[&str]) -> Vec<(PathBuf, String)> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    let mut stack: Vec<PathBuf> = roots.iter().map(|r| base.join(r)).collect();
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            if let Ok(entries) = fs::read_dir(&path) {
                stack.extend(entries.filter_map(Result::ok).map(|e| e.path()));
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            if let Ok(text) = fs::read_to_string(&path) {
                out.push((path, blank(&text)));
            }
        }
    }
    out.sort();
    out
}

/// A source text with its comments, strings and characters blanked to spaces, its lines kept.
pub fn blank(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let keep = |c: char| if c == '\n' { '\n' } else { ' ' };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(keep(chars[i]));
                    i += 1;
                }
            }
        } else if c == 'r' && (next == Some('#') || next == Some('"')) && !ident_before(&chars, i) {
            let mut hashes = 0;
            let mut j = i + 1;
            while chars.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if chars.get(j) != Some(&'"') {
                out.push(c);
                i += 1;
                continue;
            }
            out.push_str(&" ".repeat(j + 1 - i));
            i = j + 1;
            while i < chars.len() {
                if chars[i] == '"' && (0..hashes).all(|h| chars.get(i + 1 + h) == Some(&'#')) {
                    out.push_str(&" ".repeat(1 + hashes));
                    i += 1 + hashes;
                    break;
                }
                out.push(keep(chars[i]));
                i += 1;
            }
        } else if c == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < chars.len() {
                    out.push(keep(chars[i]));
                    i += 1;
                }
            }
            out.push(' ');
            i += 1;
        } else if c == '\'' {
            let literal = matches!(
                (next, chars.get(i + 2)),
                (Some('\\'), _) | (Some(_), Some('\''))
            );
            if literal {
                out.push(' ');
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    if chars[i] == '\\' {
                        out.push(' ');
                        i += 1;
                    }
                    out.push(' ');
                    i += 1;
                }
                out.push(' ');
                i += 1;
            } else {
                out.push(c);
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn ident_before(chars: &[char], at: usize) -> bool {
    at > 0 && (chars[at - 1].is_alphanumeric() || chars[at - 1] == '_')
}

/// The index of the delimiter that closes the one at `open`.
fn closing(text: &[u8], open: usize) -> Option<usize> {
    let (o, c) = match text[open] {
        b'{' => (b'{', b'}'),
        b'(' => (b'(', b')'),
        b'[' => (b'[', b']'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (i, b) in text.iter().enumerate().skip(open) {
        if *b == o {
            depth += 1;
        } else if *b == c {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn word_at(text: &str, at: usize, word: &str) -> bool {
    let bytes = text.as_bytes();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    text[at..].starts_with(word)
        && (at == 0 || !ident(bytes[at - 1]))
        && bytes.get(at + word.len()).is_none_or(|b| !ident(*b))
}

/// Each occurrence of a word, as an identifier.
fn words(text: &str, word: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(word) {
        let at = from + at;
        if word_at(text, at, word) {
            out.push(at);
        }
        from = at + word.len();
    }
    out
}

fn ident_after(text: &str, at: usize) -> String {
    text[at..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
        .collect()
}

/// The public functions and constants directly in a body, at its own depth, and the macros it
/// invokes there.
fn items_of(body: &str) -> (BTreeSet<String>, Vec<String>) {
    let bytes = body.as_bytes();
    let mut names = BTreeSet::new();
    let mut invoked = Vec::new();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && word_at(body, i, "pub") {
            let rest = body[i + 3..].trim_start();
            let rest = rest
                .strip_prefix("(crate)")
                .map(str::trim_start)
                .unwrap_or(rest);
            if !body[i + 3..].trim_start().starts_with('(') {
                let mut rest = rest;
                for qualifier in ["const ", "unsafe ", "async ", "extern "] {
                    if rest.starts_with("const fn") || !rest.starts_with(qualifier) {
                        continue;
                    }
                    if qualifier == "const " {
                        break;
                    }
                    rest = rest[qualifier.len()..].trim_start();
                }
                let rest = rest.strip_prefix("const fn ").map(|r| format!("fn {r}"));
                let rest = rest.as_deref().unwrap_or(rest_of(body, i));
                if let Some(name) = rest.strip_prefix("fn ") {
                    names.insert(ident_after(name, 0));
                } else if let Some(name) = rest.strip_prefix("const ") {
                    names.insert(ident_after(name, 0));
                }
            }
        }
        if depth == 0 && bytes[i] == b'!' && i > 0 {
            let start = body[..i]
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |p| p + 1);
            let name = &body[start..i];
            let after = body[i + 1..].trim_start();
            if !name.is_empty() && after.starts_with(['(', '{', '[']) && name != "macro_rules" {
                invoked.push(name.to_string());
            }
        }
        i += 1;
    }
    (names, invoked)
}

fn rest_of(body: &str, at: usize) -> &str {
    body[at + 3..].trim_start()
}

/// A macro: its matcher's parameters of `ident`, in order; the items its body gives where it
/// is invoked inside an `impl`; and the `impl $param` blocks of its body.
#[derive(Clone, Debug, Default)]
struct Macro {
    params: Vec<String>,
    items: BTreeSet<String>,
    invoked: Vec<String>,
    impls: Vec<(String, BTreeSet<String>, Vec<String>)>,
}

/// The public surface of a crate, as its source states it.
#[derive(Clone, Debug, Default)]
pub struct Surface {
    /// Of each type, its public functions and constants.
    pub members: BTreeMap<String, BTreeSet<String>>,
    /// The names the crate's root exports.
    pub exports: BTreeSet<String>,
    /// Each type whose `Debug` is derived, and each whose is written by hand.
    pub derived: BTreeSet<String>,
    pub by_hand: BTreeSet<String>,
}

fn impl_target(header: &str) -> Option<String> {
    let header = header.trim();
    if header.contains(" for ") {
        return None;
    }
    let mut rest = header.strip_prefix("impl")?.trim_start();
    if rest.starts_with('<') {
        let bytes = rest.as_bytes();
        let mut depth = 0;
        let mut end = 0;
        for (i, b) in bytes.iter().enumerate() {
            match b {
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = rest[end..].trim_start();
    }
    let path: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':' || *c == '$')
        .collect();
    Some(path.rsplit("::").next().unwrap_or(&path).to_string())
}

/// Each `impl` block of a text: its target, its items and the macros it invokes.
fn impls_of(text: &str) -> Vec<(String, BTreeSet<String>, Vec<String>)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for at in words(text, "impl") {
        let Some(open) = text[at..].find('{').map(|o| at + o) else {
            continue;
        };
        let header = &text[at..open];
        if header.contains(';') {
            continue;
        }
        let Some(target) = impl_target(header) else {
            continue;
        };
        let Some(close) = closing(bytes, open) else {
            continue;
        };
        let (items, invoked) = items_of(&text[open + 1..close]);
        out.push((target, items, invoked));
    }
    out
}

fn macros_of(text: &str) -> (BTreeMap<String, Macro>, Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut out = BTreeMap::new();
    let mut spans = Vec::new();
    for at in words(text, "macro_rules") {
        let after = &text[at + "macro_rules".len()..];
        let Some(rest) = after.trim_start().strip_prefix('!') else {
            continue;
        };
        let name = ident_after(rest, 0);
        let Some(open) = text[at..].find('{').map(|o| at + o) else {
            continue;
        };
        let Some(close) = closing(bytes, open) else {
            continue;
        };
        spans.push((at, close));
        let body = &text[open + 1..close];
        let mut m = Macro::default();
        if let Some(arrow) = body.find("=>") {
            let matcher = &body[..arrow];
            let mut depth_repeat = 0i32;
            let mb = matcher.as_bytes();
            let mut i = 0;
            while i < mb.len() {
                if mb[i] == b'$' && mb.get(i + 1) == Some(&b'(') {
                    depth_repeat += 1;
                    i += 2;
                    continue;
                }
                if mb[i] == b')' && depth_repeat > 0 {
                    depth_repeat -= 1;
                }
                if mb[i] == b'$' {
                    let name = ident_after(&matcher[i + 1..], 0);
                    let tail = &matcher[i + 1 + name.len()..];
                    if depth_repeat == 0 && tail.trim_start().starts_with(":ident") {
                        m.params.push(name);
                    } else if depth_repeat == 0 {
                        m.params.push(String::new());
                    }
                }
                i += 1;
            }
            let rules = &body[arrow + 2..];
            m.impls = impls_of(rules);
            let mut outside = rules.to_string();
            for (target, _, _) in &m.impls {
                let _ = target;
            }
            if let Some(open) = rules.find('{') {
                if let Some(close) = closing(rules.as_bytes(), open) {
                    outside = rules[open + 1..close].to_string();
                }
            }
            let without_impls = strip_impls(&outside);
            let (items, invoked) = items_of(&without_impls);
            m.items = items;
            m.invoked = invoked;
        }
        out.insert(name, m);
    }
    (out, spans)
}

fn strip_impls(text: &str) -> String {
    let mut out = text.to_string();
    let bytes = text.as_bytes();
    for at in words(text, "impl") {
        if let Some(open) = text[at..].find('{').map(|o| at + o) {
            if let Some(close) = closing(bytes, open) {
                let blanked = " ".repeat(close + 1 - at);
                out.replace_range(at..=close, &blanked);
            }
        }
    }
    out
}

fn expand(
    macros: &BTreeMap<String, Macro>,
    names: &[String],
    seen: &mut BTreeSet<String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for name in names {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(m) = macros.get(name) {
            out.extend(m.items.iter().cloned());
            out.extend(expand(macros, &m.invoked, seen));
        }
    }
    out
}

/// The surface of the crate whose source is under `roots`.
pub fn surface(roots: &[&str]) -> Surface {
    let files = sources(roots);
    let mut macros = BTreeMap::new();
    for (_, text) in &files {
        macros.extend(macros_of(text).0);
    }
    let mut out = Surface::default();
    for (path, text) in &files {
        let (_, spans) = macros_of(text);
        let mut outside = text.clone();
        for (start, end) in &spans {
            let blanked = " ".repeat(end + 1 - start);
            outside.replace_range(*start..=*end, &blanked);
        }
        for (target, items, invoked) in impls_of(&outside) {
            let mut all = items;
            all.extend(expand(&macros, &invoked, &mut BTreeSet::new()));
            out.members.entry(target).or_default().extend(all);
        }
        let bytes = outside.as_bytes();
        for (name, m) in &macros {
            for at in words(&outside, name) {
                let after = outside[at + name.len()..].trim_start();
                let Some(after) = after.strip_prefix('!') else {
                    continue;
                };
                let open = outside.len() - after.trim_start().len();
                if !matches!(bytes.get(open), Some(b'(' | b'{' | b'[')) {
                    continue;
                }
                let Some(close) = closing(bytes, open) else {
                    continue;
                };
                let inside = strip_attributes(&outside[open + 1..close]);
                let args: Vec<String> = inside.split(',').map(|a| a.trim().to_string()).collect();
                for (target, items, invoked) in &m.impls {
                    let Some(param) = target.strip_prefix('$') else {
                        continue;
                    };
                    let Some(position) = m.params.iter().position(|p| p == param) else {
                        continue;
                    };
                    let Some(bound) = args.get(position) else {
                        continue;
                    };
                    let mut all = items.clone();
                    all.extend(expand(&macros, invoked, &mut BTreeSet::new()));
                    out.members.entry(bound.clone()).or_default().extend(all);
                }
            }
        }
        if path.file_name().is_some_and(|n| n == "lib.rs") {
            out.exports.extend(exports_of(&outside));
        }
        for kind in ["struct", "enum"] {
            for at in words(text, kind) {
                let name = ident_after(text, at + kind.len());
                if name.is_empty() || name.starts_with('$') {
                    continue;
                }
                let before = &text[..at];
                let start = before.rfind(['}', ';']).map_or(0, |p| p + 1);
                if before[start..].contains("derive(") && before[start..].contains("Debug") {
                    out.derived.insert(name);
                }
            }
        }
        for at in words(text, "impl") {
            let header: String = text[at..].chars().take_while(|c| *c != '{').collect();
            if header.contains("Debug for ") {
                let name = header.rsplit("Debug for ").next().unwrap_or("");
                let name = ident_after(name, 0);
                out.by_hand.insert(short_type(&name).to_string());
            }
        }
    }
    for (_, text) in &files {
        let _ = text;
    }
    out
}

fn strip_attributes(text: &str) -> String {
    let mut out = String::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' && bytes.get(i + 1) == Some(&b'[') {
            if let Some(close) = closing(bytes, i + 1) {
                i = close + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn exports_of(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for at in words(text, "pub") {
        let rest = text[at + 3..].trim_start();
        if let Some(rest) = rest.strip_prefix("use ") {
            let end = rest.find(';').unwrap_or(rest.len());
            let item = &rest[..end];
            let names = match (item.find('{'), item.rfind('}')) {
                (Some(open), Some(close)) => item[open + 1..close].to_string(),
                _ => item.rsplit("::").next().unwrap_or(item).to_string(),
            };
            for name in names.split(',') {
                let name = name.trim();
                let name = name.rsplit(" as ").next().unwrap_or(name);
                let name = name.rsplit("::").next().unwrap_or(name).trim();
                if !name.is_empty() && name != "self" {
                    out.insert(name.to_string());
                }
            }
        } else {
            for kind in [
                "struct ", "enum ", "fn ", "const ", "trait ", "type ", "mod ", "static ",
            ] {
                if let Some(name) = rest.strip_prefix(kind) {
                    out.insert(ident_after(name, 0));
                }
            }
        }
    }
    out
}

/// The surface held: each export asked or set aside, each member of each format asked or named
/// unasked, both ways, and each error type's `Debug` derived.
pub fn surface_faults(hub: &Hub) -> Vec<String> {
    let adapter = hub.adapter;
    let mut faults = Vec::new();
    let surface = surface(adapter_roots(hub));
    let mut asked: BTreeSet<String> = BTreeSet::new();
    for f in &adapter.formats {
        asked.insert(short_type(f.type_name()).to_string());
        asked.extend(f.refusals().iter().map(|r| r.type_name.to_string()));
        asked.extend(
            f.asked_types()
                .into_iter()
                .map(|t| short_type(t).to_string()),
        );
        asked.extend(f.members().0.iter().map(|m| m.to_string()));
    }
    let set_aside: BTreeMap<&str, &str> = adapter.set_aside.iter().copied().collect();
    if hub.on("the surface") {
        for name in surface.exports.difference(&asked) {
            if !set_aside.contains_key(name.as_str()) {
                faults.push(format!("the export {name} is neither asked nor set aside"));
            }
        }
        for name in set_aside.keys() {
            if !surface.exports.contains(*name) {
                faults.push(format!(
                    "the adapter sets aside {name}, which the crate does not export"
                ));
            } else if asked.contains(*name) {
                faults.push(format!(
                    "the adapter sets aside {name}, which the reader asks"
                ));
            }
        }
        let crate_root = format!("{}::", adapter.crate_name);
        for f in &adapter.formats {
            let ty = short_type(f.type_name()).to_string();
            if !f.type_name().starts_with(&crate_root) {
                // A format of functions alone, as a library of no formats has: its type is the
                // adapter's, and each entry is a function the crate exports.
                for name in f.members().0 {
                    if !surface.exports.contains(name) {
                        faults.push(format!(
                            "the adapter asks {name} of {}, which the crate does not export",
                            f.name()
                        ));
                    }
                }
                continue;
            }
            let members = surface.members.get(&ty).cloned().unwrap_or_default();
            let (entries, unasked) = f.members();
            let unasked: BTreeSet<&str> = unasked.iter().map(|(n, _)| *n).collect();
            for name in &members {
                if !entries.contains(name.as_str()) && !unasked.contains(name.as_str()) {
                    faults.push(format!(
                        "the member {ty}::{name} is neither asked nor named unasked"
                    ));
                }
            }
            for name in entries.iter().chain(unasked.iter()) {
                if !members.contains(*name) {
                    faults.push(format!(
                        "the adapter names {ty}::{name}, which the source of {ty} has not"
                    ));
                }
            }
            for name in entries.intersection(&unasked) {
                faults.push(format!(
                    "the adapter names {ty}::{name} unasked, and asks it"
                ));
            }
        }
    }
    let by_hand: BTreeMap<&str, &str> = adapter.debug_by_hand.iter().copied().collect();
    let errors: BTreeSet<&str> = adapter
        .formats
        .iter()
        .flat_map(|f| f.refusals().iter().map(|r| r.type_name))
        .collect();
    if hub.on("the Debug is derived") {
        for name in errors {
            let derived = surface.derived.contains(name) && !surface.by_hand.contains(name);
            if !derived && !by_hand.contains_key(name) {
                faults.push(format!(
                    "the Debug of {name} is not derived, so the reader reaches not every field \
                     through it"
                ));
            }
        }
    }
    faults
}

fn adapter_roots<'a>(hub: &Hub<'a>) -> &'a [&'a str] {
    hub.adapter.source
}
