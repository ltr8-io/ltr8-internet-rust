//! The tests of the hub that every port runs, by its adapter. Each shows a hold of the reader
//! failing where the port, the suite or the adapter is planted wrong; `own_tests` shows each
//! hold's plant passing where the hold is turned off.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::Value;

use super::adapter::{Adapter, Answer, Counts, Difference, Kind, Port, Section, TOKEN};
use super::readme::{BEGIN, END};
use super::run::{self, ALONE, Line};
use super::runner::{Run, Test};
use super::suite::{Hub, Plant, Reach, hub_root, hub_root_of, open_hub, open_hub_at, skipped_by};
use super::tool::{self, TempDir, copy_dir, copy_suite, git};

/// Every test of the hub, by its name.
pub const TESTS: [Test; 17] = [
    hub("the_suite_passes", the_suite_passes),
    hub("the_line_states_every_figure", the_line_states_every_figure),
    hub(
        "a_checkout_at_another_commit_or_none_is_a_fault",
        a_checkout_at_another_commit_or_none_is_a_fault,
    ),
    hub(
        "a_checkout_changed_from_its_commit_is_a_fault",
        a_checkout_changed_from_its_commit_is_a_fault,
    ),
    hub(
        "the_variable_names_another_checkout",
        the_variable_names_another_checkout,
    ),
    hub(
        "each_plant_of_the_hub_s_tool_fails",
        each_plant_of_the_hub_s_tool_fails,
    ),
    hub(
        "each_table_of_the_readme_is_held_both_ways",
        each_table_of_the_readme_is_held_both_ways,
    ),
    hub(
        "each_entry_planted_wrong_fails",
        each_entry_planted_wrong_fails,
    ),
    hub(
        "each_figure_of_a_refusal_planted_wrong_fails",
        each_figure_of_a_refusal_planted_wrong_fails,
    ),
    hub(
        "each_write_planted_wrong_fails",
        each_write_planted_wrong_fails,
    ),
    hub("each_entry_left_out_fails", each_entry_left_out_fails),
    hub(
        "a_refusal_from_a_quiet_read_or_a_check_fails",
        a_refusal_from_a_quiet_read_or_a_check_fails,
    ),
    hub(
        "a_ranged_read_past_its_range_fails",
        a_ranged_read_past_its_range_fails,
    ),
    hub(
        "the_figures_of_the_adapter_are_held",
        the_figures_of_the_adapter_are_held,
    ),
    hub(
        "the_figures_are_counted_from_the_cases",
        the_figures_are_counted_from_the_cases,
    ),
    hub(
        "a_difference_where_the_port_answers_as_the_hub_fails",
        a_difference_where_the_port_answers_as_the_hub_fails,
    ),
    hub(
        "each_hold_turned_off_lets_a_plant_pass",
        super::mutants::each_hold_turned_off_lets_a_plant_pass,
    ),
];

const fn hub(name: &'static str, run: fn(fn() -> Adapter)) -> Test {
    Test {
        name,
        run: Run::Hub(run),
    }
}

/// Every case of the suite that no declaration skips is judged and passes, and the figures of
/// the run are the adapter's.
pub fn the_suite_passes(make: fn() -> Adapter) {
    let adapter = &make();
    let hub = open_hub(adapter);
    let line = run::run(&hub, true);
    println!("{}", line.text());
    if let Some(path) = std::env::var_os("LTR8_WRITE_COUNTS") {
        fs::write(path, line.counts_text()).expect("the counts are written");
    }
    if !line.ok() {
        panic!("{}", line.text());
    }
}

/// The line states every figure of the run, and the notes list under one heading of `NOT HELD`
/// every claim the run could not hold, counted.
pub fn the_line_states_every_figure(make: fn() -> Adapter) {
    let adapter = &make();
    let hub = open_hub(adapter);
    let line = run::run(&hub, true);
    let text = line.text();
    let first = text.lines().next().unwrap_or_default();
    let mut wanted = vec![
        format!("the suite of {}:", line.commit),
        format!(" {} files,", line.files),
        format!(" {} cases,", line.cases),
        format!(" {} run,", line.run),
        format!(" {} passed,", line.passed),
        format!(" {} failed,", line.failed.len()),
        format!(" {} listed as differences;", line.differences),
        format!("; {} faults", line.faults.len()),
    ];
    for (name, n) in &line.skipped {
        wanted.push(format!("{name} {n}"));
    }
    for want in &wanted {
        assert!(
            first.contains(want.as_str()),
            "the line {first:?} does not state {want:?}"
        );
    }
    assert_eq!(line.cases, line.run + line.skipped.values().sum::<u64>());
    assert_eq!(line.run, line.passed + line.failed.len() as u64);
    let unheld: Vec<&String> = line
        .notes
        .iter()
        .filter(|n| n.starts_with("NOT HELD: "))
        .collect();
    if let Some(head) = unheld.first() {
        let count = format!("NOT HELD: {} claims", unheld.len() - 1);
        assert!(
            head.starts_with(&count),
            "the heading {head:?} counts not {}",
            unheld.len() - 1
        );
        let at = line
            .notes
            .iter()
            .position(|n| n == *head)
            .unwrap_or_default();
        for (i, note) in line.notes.iter().enumerate() {
            let under = i > at && i < at + unheld.len();
            assert_eq!(
                note.starts_with("NOT HELD: "),
                under || i == at,
                "{note} is out of place"
            );
        }
    }
}

fn faults_of(hub: &Hub) -> Vec<String> {
    let line = run::run(hub, true);
    let mut out = line.faults.clone();
    out.extend(line.failed.keys().map(|id| format!("{id} failed")));
    out
}

/// A copy of the suite at no commit of git, and one at another commit than the pin, are each a
/// fault of the run, and skip nothing.
pub fn a_checkout_at_another_commit_or_none_is_a_fault(make: fn() -> Adapter) {
    let adapter = &make();
    let root = hub_root(adapter);
    let copy = copy_suite(&root, "no-commit");
    let hub = open_hub_at(adapter, &copy.path, Plant::default(), None);
    let faults = faults_of(&hub);
    assert!(
        faults.iter().any(|f| f.contains("is at no commit of git")),
        "a copy at no commit gave {faults:?}"
    );
    git(&copy.path, &["init", "-q"]).expect("a repository");
    git(&copy.path, &["add", "-A"]).expect("the files added");
    git(&copy.path, &["commit", "-q", "-m", "another"]).expect("a commit");
    let hub = open_hub_at(adapter, &copy.path, Plant::default(), None);
    let faults = faults_of(&hub);
    assert!(
        faults.iter().any(|f| f.contains(", and the pin is ")),
        "a checkout at another commit gave {faults:?}"
    );
    let line = run::run(&hub, true);
    assert!(
        !line.ok() && line.run > 0,
        "the run skipped its cases: {}",
        line.text()
    );
}

/// A checkout at the pin whose suite was changed after it was fetched is a fault of the run.
pub fn a_checkout_changed_from_its_commit_is_a_fault(make: fn() -> Adapter) {
    let adapter = &make();
    let root = hub_root(adapter);
    let copy = TempDir::new("changed");
    copy_dir(&root, &copy.path);
    let hub = open_hub_at(adapter, &copy.path, Plant::default(), None);
    assert!(
        hub.faults.is_empty(),
        "a whole copy of the checkout gave {:?}",
        hub.faults
    );
    let readme = copy.path.join("conformance/cases/README.md");
    let mut text = fs::read_to_string(&readme).expect("the README");
    text.push('\n');
    fs::write(&readme, text).expect("the README written");
    let hub = open_hub_at(adapter, &copy.path, Plant::default(), None);
    assert!(
        hub.faults
            .iter()
            .any(|f| f.contains("differs from its commit")),
        "a changed checkout gave {:?}",
        hub.faults
    );
}

/// The adapter's variable names another checkout, which is then the one read; and with none the
/// fetched one is read.
pub fn the_variable_names_another_checkout(make: fn() -> Adapter) {
    let adapter = &make();
    let elsewhere = TempDir::new("elsewhere");
    let named = hub_root_of(adapter, Some(elsewhere.path.clone().into_os_string()));
    assert_eq!(named, elsewhere.path);
    let fetched = hub_root_of(adapter, None);
    assert!(
        fetched.ends_with(Path::new(".references/hubs").join(adapter.hub)),
        "the fetched checkout is {}",
        fetched.display()
    );
    let hub = open_hub_at(adapter, &elsewhere.path, Plant::default(), None);
    assert!(!hub.faults.is_empty(), "an empty checkout gave no fault");
}

/// The line of the file of a case, by its id.
fn line_of<'t>(text: &'t str, id: &str) -> Option<(usize, &'t str)> {
    let head = format!("{{\"id\": \"{id}\",");
    text.split('\n')
        .enumerate()
        .find(|(_, l)| l.starts_with(&head))
}

/// What a note of the hub's tool names: a file of the suite and, of a case, its id.
fn named_by(note: &str, files: &BTreeSet<String>) -> (Option<String>, Option<String>) {
    let first = note.split(": ").next().unwrap_or(note);
    if files.contains(first) {
        return (Some(first.to_string()), None);
    }
    let id = first.to_string();
    let file = files
        .iter()
        .find(|f| id.starts_with(&format!("{}.", f.trim_end_matches(".json"))))
        .cloned();
    (file, Some(id))
}

/// Each plant of the hub's tool, of each of its three kinds, alone in a copy of the suite that
/// carries the pin, fails the run: a fault, or the case it changed failed. A plant of a case the
/// port skips proves nothing, and is reported as not proved.
pub fn each_plant_of_the_hub_s_tool_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let root = hub_root(adapter);
    let original = open_hub(adapter);
    let cases = root.join("conformance/cases");
    let files: BTreeSet<String> = fs::read_dir(&cases)
        .expect("the suite")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut unproved = Vec::new();
    let mut failed = Vec::new();
    let mut held = 0;
    for kind in ["answer", "layout", "write"] {
        let planted = TempDir::new(kind);
        let notes = tool::plant(&root, kind, &planted.path).unwrap_or_else(|e| panic!("{e}"));
        if notes.is_empty() {
            println!("the hub's tool plants nothing of the kind {kind} in this suite");
        }
        for note in notes {
            if note.starts_with("the suite: ") {
                // The tool's note that it planted nothing of the kind: no plant to fail.
                println!("the hub's tool, of the kind {kind}: {note}");
                continue;
            }
            let (file, id) = named_by(&note, &files);
            let Some(file) = file else {
                failed.push(format!(
                    "{kind}: the note {note:?} names no file of the suite"
                ));
                continue;
            };
            let skipped = id
                .as_ref()
                .and_then(|id| original.cases().find(|c| &c.id == id));
            if let Some(case) = skipped.filter(|c| skipped_by(&original, c).is_some()) {
                unproved.push(format!("{kind}: {note}: the port skips {}", case.id));
                continue;
            }
            let copy = copy_suite(&root, "one-plant");
            let from = planted.path.join("conformance/cases").join(&file);
            let into = copy.path.join("conformance/cases").join(&file);
            let planted_text = fs::read_to_string(&from).unwrap_or_default();
            let text = fs::read_to_string(&into).unwrap_or_default();
            let one = match &id {
                Some(id) if planted_text.split('\n').count() == text.split('\n').count() => {
                    match (line_of(&text, id), line_of(&planted_text, id)) {
                        (Some((at, _)), Some((_, line))) => {
                            let mut lines: Vec<&str> = text.split('\n').collect();
                            lines[at] = line;
                            lines.join("\n")
                        }
                        _ => planted_text.clone(),
                    }
                }
                _ => planted_text.clone(),
            };
            if one == text {
                failed.push(format!(
                    "{kind}: {note}: the plant changed nothing of {file}"
                ));
                continue;
            }
            fs::write(&into, one).expect("the plant written");
            let hub = open_hub_at(adapter, &copy.path, Plant::default(), Some(&root));
            let mut found = hub.faults.clone();
            if found.is_empty() {
                let line = run::run(&hub, true);
                found.extend(line.faults);
                found.extend(line.failed.keys().cloned());
            }
            if found.is_empty() {
                failed.push(format!("{kind}: {note}: the run passed"));
            } else {
                held += 1;
            }
        }
    }
    for note in &unproved {
        println!("not proved: {note}");
    }
    assert!(
        failed.is_empty(),
        "plants of the hub's tool the reader passed: {failed:#?}"
    );
    assert!(held > 0, "no plant of the hub's tool was held");
}

/// A table of the README's lines outside the contract: its section, its rows' line numbers, and
/// its header's cells.
fn tables_outside(text: &str) -> Vec<(String, Vec<usize>, Vec<String>)> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    let mut inside = false;
    let mut heading = String::new();
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        if line.trim() == BEGIN {
            inside = true;
        } else if line.trim() == END {
            inside = false;
        } else if let Some(h) = line.strip_prefix("## ") {
            heading = h.to_string();
        }
        let header =
            line.starts_with('|') && lines.get(at + 1).is_some_and(|l| l.starts_with("|---"));
        if !inside && header {
            let cells: Vec<String> = line
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().to_string())
                .collect();
            let mut rows = Vec::new();
            let mut row = at + 2;
            while lines.get(row).is_some_and(|l| l.starts_with('|')) {
                rows.push(row);
                row += 1;
            }
            out.push((heading.clone(), rows, cells));
            at = row;
            continue;
        }
        at += 1;
    }
    out
}

/// The names in backquotes of a row's first cell.
fn names_in_row(line: &str) -> Vec<String> {
    super::readme::names_in(
        super::readme::cells_of(line)
            .first()
            .map_or("", |c| c.as_str()),
    )
}

/// The README planted in a copy, and whether the reader finds a fault of it.
fn readme_planted(adapter: &Adapter, root: &Path, text: &str) -> Vec<String> {
    let copy = copy_suite(root, "readme");
    fs::write(copy.path.join("conformance/cases/README.md"), text).expect("the README written");
    let hub = open_hub_at(adapter, &copy.path, Plant::default(), Some(root));
    if !hub.faults.is_empty() {
        return hub.faults.clone();
    }
    faults_of(&hub)
}

/// A figure of a cell moved by one, keeping its layout: `1,481` to `1,482`.
fn moved_figure(cell: &str) -> Option<String> {
    let digits: String = cell.chars().filter(char::is_ascii_digit).collect();
    let n: u64 = digits.parse().ok()?;
    let more = (n + 1).to_string();
    if cell.contains(',') {
        let mut out = String::new();
        for (i, c) in more.chars().enumerate() {
            if i > 0 && (more.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(c);
        }
        Some(out)
    } else {
        Some(more)
    }
}

/// A row with the figure of one of its cells moved by one.
fn row_moved(line: &str, column: usize) -> Option<String> {
    let mut cells: Vec<String> = line
        .trim_matches('|')
        .split('|')
        .map(str::to_string)
        .collect();
    let moved = moved_figure(cells.get(column)?)?;
    cells[column] = format!(" {moved} ");
    Some(format!("|{}|", cells.join("|")))
}

/// The README's plants, each a fault the reader must find, by what it changed: of each table the
/// reader reads, the name of its first row changed, a row whose names no other row gives dropped,
/// and a figure of its first row moved by one (and the total with it, of the families); the
/// families' total alone moved by one; and the contract's version changed. A table the reader
/// reads not is of a section the adapter states. Beside them, the plants a reader may pass where
/// the README states a name again elsewhere: a first row dropped, a row given another's formats,
/// and a row of one format fewer, which the mutants try.
pub fn readme_plants(text: &str) -> (Vec<(String, String)>, Vec<(String, String)>) {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out = Vec::new();
    let mut mutants = Vec::new();
    let with = |at: usize, line: &str| {
        let mut planted: Vec<&str> = lines.clone();
        planted[at] = line;
        planted.join("\n")
    };
    let kinds = [
        "Format",
        "Reason",
        "Option",
        "Constraint",
        "Refusal",
        "Capability",
        "Family",
    ];
    for (heading, rows, header) in tables_outside(text) {
        let read = header.iter().any(|h| kinds.contains(&h.as_str()))
            || header
                .first()
                .is_some_and(|h| h.starts_with("`max_length` of"));
        let Some(&first) = rows.first().filter(|_| read) else {
            continue;
        };
        let row = lines[first];
        let name = row.split('`').nth(1).unwrap_or_default();
        let renamed = row.replacen(&format!("`{name}`"), "`planted_name`", 1);
        out.push((
            format!("the name {name} of a row of a table of {heading} changed"),
            with(first, &renamed),
        ));
        let unique = rows.iter().copied().find(|r| {
            let names = names_in_row(lines[*r]);
            !lines[*r].starts_with("| Total")
                && !names.is_empty()
                && names.iter().all(|n| {
                    lines.iter().enumerate().all(|(i, l)| {
                        i == *r || !l.starts_with('|') || !names_in_row(l).contains(n)
                    })
                })
        });
        if let Some(at) = unique {
            let mut planted: Vec<&str> = lines.clone();
            planted.remove(at);
            out.push((
                format!("a row of a table of {heading} dropped: {}", lines[at]),
                planted.join("\n"),
            ));
        }
        // Plants a reader may pass, where the README states the name again elsewhere, which the
        // mutants try alone.
        if unique != Some(first) && !row.starts_with("| Total") {
            let mut planted: Vec<&str> = lines.clone();
            planted.remove(first);
            mutants.push((
                format!("the first row of a table of {heading} dropped: {row}"),
                planted.join("\n"),
            ));
        }
        let of = header.iter().enumerate().position(|(at, h)| {
            at > 0 && ["Of", "Format", "Formats", "Reads"].contains(&h.as_str())
        });
        let cells = |line: &str| -> Vec<String> {
            line.trim_matches('|')
                .split('|')
                .map(str::to_string)
                .collect()
        };
        let mover = unique.unwrap_or(first);
        if let Some(of) = of {
            let mine = cells(lines[mover]).get(of).cloned().unwrap_or_default();
            let other = rows
                .iter()
                .map(|r| cells(lines[*r]).get(of).cloned().unwrap_or_default())
                .find(|c| c.trim() != mine.trim() && c.contains('`'));
            if let Some(other) = other {
                let mut moved = cells(lines[mover]);
                moved[of] = other;
                let moved = format!("|{}|", moved.join("|"));
                mutants.push((
                    format!("a row of a table of {heading} given another's formats"),
                    with(mover, &moved),
                ));
            }
            for at in rows.iter().copied() {
                let mut each = cells(lines[at]);
                let Some(cell) = each.get(of).cloned() else {
                    continue;
                };
                let Some(cut) = cell.rfind(", `") else {
                    continue;
                };
                each[of] = format!("{} ", &cell[..cut]);
                let fewer = format!("|{}|", each.join("|"));
                mutants.push((
                    format!("a row of a table of {heading} of one format fewer"),
                    with(at, &fewer),
                ));
                break;
            }
        }
        if header.first().is_some_and(|h| h == "Capability") {
            let added = format!("{row}\n| `planted_capability` | 0 | it plants |");
            out.push((
                format!("a row of 0 cases added to the table of {heading}"),
                with(first, &added),
            ));
        }
        let total = rows
            .iter()
            .copied()
            .find(|r| lines[*r].starts_with("| Total"));
        let column = header.iter().position(|h| h == "Cases" || h == "Ceiling");
        if let Some(moved) = column.and_then(|c| row_moved(row, c)) {
            let mut planted: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            planted[first] = moved;
            if let (Some(total), "Family") = (total, header[0].as_str()) {
                planted[total] = row_moved(lines[total], 1).unwrap_or_default();
            }
            out.push((
                format!("a figure of a table of {heading} moved by one"),
                planted.join("\n"),
            ));
        }
        if let (Some(total), "Family") = (total, header[0].as_str()) {
            if let Some(moved) = row_moved(lines[total], 1) {
                out.push((
                    "the total of the families moved by one".into(),
                    with(total, &moved),
                ));
            }
        }
    }
    if let Some(at) = lines
        .iter()
        .position(|l| l.starts_with("The cases are written to version "))
    {
        let version = "The cases are written to version 9 of the case format.";
        out.push((
            "the version of the contract changed".into(),
            with(at, version),
        ));
    }
    (out, mutants)
}

/// Each plant of the README the reader reads gives a fault, of every table it reads.
pub fn each_table_of_the_readme_is_held_both_ways(make: fn() -> Adapter) {
    let adapter = &make();
    let root = hub_root(adapter);
    let text = fs::read_to_string(root.join("conformance/cases/README.md")).expect("the README");
    let (plants, _) = readme_plants(&text);
    let mut passed = Vec::new();
    for (what, planted) in &plants {
        if readme_planted(adapter, &root, planted).is_empty() {
            passed.push(what.clone());
        }
    }
    for want in ["dropped", "changed", "moved by one", "the version"] {
        assert!(
            plants.iter().any(|(w, _)| w.contains(want)),
            "no plant of the README {want}"
        );
    }
    assert!(
        passed.is_empty(),
        "plants of the README the reader passed: {passed:#?}"
    );
}

/// Each name the reader tallies, with the cases that ask it, from one run.
fn asked_by(hub: &Hub) -> BTreeMap<String, Vec<usize>> {
    let cases: Vec<_> = hub.cases().collect();
    let mut out: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (at, case) in cases.iter().enumerate() {
        if skipped_by(hub, case).is_some() {
            continue;
        }
        let _ = run::judged(hub, case);
        for name in hub.tally.borrow().case.keys() {
            if !run::run_alone(name) {
                out.entry(name.clone()).or_default().push(at);
            }
        }
    }
    out
}

/// Whether a plant fails one of the cases given, judging them in turn until one does.
fn fails_some(hub: &Hub, cases: &[usize]) -> bool {
    let all: Vec<_> = hub.cases().collect();
    cases
        .iter()
        .any(|at| !run::judged(hub, all[*at]).is_empty())
}

type Wrong = fn(&mut Answer) -> bool;

/// The plants of an answer: each answers whether it changed the answer it was given.
const ANSWER_PLANTS: [(&str, Wrong); 1] = [("the answer changed", |answer| {
    *answer = match answer.clone() {
        Answer::Value(v) => Answer::Value(Value::Array(vec![Value::from("planted"), v])),
        Answer::Refused(_) => Answer::Value(Value::from("planted")),
        Answer::Absent => Answer::Value(Value::Null),
        Answer::Bool(b) => Answer::Bool(!b),
        Answer::Borrowed { same, shown } => Answer::Borrowed { same: !same, shown },
        Answer::Called { answer, mut calls } => match answer {
            Some(Ok(token)) => Answer::Called {
                answer: Some(Ok(token + 1)),
                calls,
            },
            Some(Err(_)) | None => {
                calls.push(Value::from("planted"));
                Answer::Called {
                    answer: Some(Ok(TOKEN)),
                    calls,
                }
            }
        },
    };
    true
})];

fn plant_answers(hub: &mut Hub, name: &str, wrong: Wrong) {
    let name = name.to_string();
    hub.plant = Plant {
        answer: Some(Box::new(move |tallied, answer| {
            if tallied == name {
                wrong(answer);
            }
        })),
        ..Plant::default()
    };
}

/// The names of the tally that are the questions of an entry point, and not the reader's own.
fn entries(asked: &BTreeMap<String, Vec<usize>>) -> Vec<(&String, &Vec<usize>)> {
    let own = [
        ": STANDARD",
        ": make",
        ": rebuilt from its accessors",
        ": read again",
        ": read again, nothing read",
        ": written past the ceiling",
    ];
    asked
        .iter()
        .filter(|(n, _)| !own.iter().any(|o| n.ends_with(o)))
        .filter(|(n, _)| {
            !["held by no ", "declined by "]
                .iter()
                .any(|w| n.contains(w))
        })
        .filter(|(n, _)| {
            !n.contains("(String")
                && !n.contains("(Vec<u8>")
                && !n.contains(", String")
                && !n.contains(", Vec<u8>")
        })
        .collect()
}

/// Each entry point's answer, planted wrong in turn, fails a case that asks it: every read in
/// every form, every check, the standard format and the read back.
pub fn each_entry_planted_wrong_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let mut hub = open_hub(adapter);
    let asked = asked_by(&hub);
    let mut passed = Vec::new();
    let mut held = 0;
    for (name, cases) in entries(&asked) {
        for (what, wrong) in ANSWER_PLANTS {
            plant_answers(&mut hub, name, wrong);
            if fails_some(&hub, cases) {
                held += 1;
            } else {
                passed.push(format!("{name}: {what}"));
            }
        }
    }
    println!("{held} entry points planted wrong, each failed");
    assert!(
        passed.is_empty(),
        "entry points planted wrong that passed: {passed:#?}"
    );
}

/// The plants of a refusal's figures, each of a hold of its own.
const REFUSAL_PLANTS: [(&str, fn(&mut Port)); 9] = [
    ("the kind", |p| {
        p.said.kind = if p.said.kind == Kind::Syntax {
            Kind::Constraint
        } else {
            Kind::Syntax
        }
    }),
    ("the name", |p| p.said.name.push_str("_PLANTED")),
    ("the index", |p| {
        p.said.index = Some(p.said.index.map_or(0, |i| i + 1))
    }),
    ("the count", |p| {
        p.said.count = Some(p.said.count.map_or(0, |c| c + 1))
    }),
    ("the bound", |p| p.said.bound = Some(Value::from("planted"))),
    ("the crate's own", |p| p.type_name = "other_crate::Error"),
    ("the type and variant", |p| p.variant = "Planted".into()),
    ("no source", |p| p.sourceless = false),
    ("the adapter reads the error's fields", |p| {
        p.fields.push(("index".into(), "999999".into()));
        p.fields.push(("count".into(), "999999".into()));
    }),
];

/// Each figure of a refusal, planted wrong in every refusal an entry gives, fails some case: its
/// kind, its name, its index, its count, its bound, its type, its variant, its source, the fields
/// its Debug holds, and text of an input in its message.
pub fn each_figure_of_a_refusal_planted_wrong_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let mut hub = open_hub(adapter);
    let asked = asked_by(&hub);
    let mut passed = Vec::new();
    for (what, wrong) in REFUSAL_PLANTS {
        hub.plant = Plant {
            answer: Some(Box::new(move |_, answer| {
                if let Answer::Refused(port) = answer {
                    wrong(port);
                }
                if let Answer::Called {
                    answer: Some(Err(port)),
                    ..
                } = answer
                {
                    wrong(port);
                }
            })),
            wrote: Some(Box::new(move |_, wrote| {
                if let Err(port) = &mut wrote.answer {
                    wrong(port);
                }
            })),
            ..Plant::default()
        };
        let mut cases: Vec<usize> = asked.values().flatten().copied().collect();
        cases.sort_unstable();
        cases.dedup();
        if !fails_some(&hub, &cases) {
            passed.push(what);
        }
    }
    let mut cases: Vec<usize> = asked.values().flatten().copied().collect();
    cases.sort_unstable();
    cases.dedup();
    for (what, plant) in [
        (
            "the text of a refusal",
            Plant {
                leak: true,
                ..Plant::default()
            },
        ),
        (
            "the octets of a refusal in hexadecimal",
            Plant {
                leak_hex: true,
                ..Plant::default()
            },
        ),
        (
            "words of a figure of the text",
            Plant {
                words_of_text: true,
                ..Plant::default()
            },
        ),
    ] {
        hub.plant = plant;
        if !fails_some(&hub, &cases) {
            passed.push(what);
        }
    }
    assert!(
        passed.is_empty(),
        "figures of a refusal planted wrong that passed: {passed:?}"
    );
}

/// The plants of a write, each of a hold of its own.
const WRITE_PLANTS: [(&str, fn(&mut super::adapter::Wrote)); 4] = [
    ("the answer turned", |w| {
        w.answer = match w.answer {
            Ok(()) => Err(Port::planted()),
            Err(_) => Ok(()),
        }
    }),
    ("the text written", |w| {
        if w.answer.is_ok() {
            w.after.push(b'x');
        }
    }),
    ("the sink is kept", |w| w.after = b"planted".to_vec()),
    ("a refused write writes nothing", |w| {
        if w.answer.is_err() {
            w.capacity.1 += 1;
        }
    }),
];

/// Each write into each sink, its answer turned, fails a case that asks it; and in every write,
/// its text, what the sink held and the sink of a refused write, each planted wrong, fail.
pub fn each_write_planted_wrong_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let mut hub = open_hub(adapter);
    let asked = asked_by(&hub);
    let writes: Vec<(&String, &Vec<usize>)> = asked
        .iter()
        .filter(|(n, _)| {
            n.contains("(String")
                || n.contains("(Vec<u8>")
                || n.contains(", String")
                || n.contains(", Vec<u8>")
        })
        .collect();
    let mut passed = Vec::new();
    for (name, cases) in &writes {
        let name = name.to_string();
        let tallied = name.clone();
        hub.plant = Plant {
            wrote: Some(Box::new(move |at, wrote| {
                if at == tallied {
                    (WRITE_PLANTS[0].1)(wrote);
                }
            })),
            ..Plant::default()
        };
        if !fails_some(&hub, cases) {
            passed.push(format!("{name}: {}", WRITE_PLANTS[0].0));
        }
    }
    let mut all: Vec<usize> = writes.iter().flat_map(|(_, c)| c.iter().copied()).collect();
    all.sort_unstable();
    all.dedup();
    for (what, wrong) in &WRITE_PLANTS[1..] {
        let wrong = *wrong;
        hub.plant = Plant {
            wrote: Some(Box::new(move |_, wrote| wrong(wrote))),
            ..Plant::default()
        };
        if !fails_some(&hub, &all) {
            passed.push(what.to_string());
        }
    }
    assert!(
        passed.is_empty(),
        "writes planted wrong that passed: {passed:#?}"
    );
}

/// Each question of the tally, left unasked as an adapter that does not ask it, fails the first
/// case that asks it.
pub fn each_entry_left_out_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let mut hub = open_hub(adapter);
    let asked = asked_by(&hub);
    let mut passed = Vec::new();
    let questions = asked.iter().filter(|(n, _)| {
        !["held by no ", "declined by "]
            .iter()
            .any(|w| n.contains(w))
    });
    for (name, cases) in questions {
        hub.plant = Plant {
            drop: BTreeSet::from([name.clone()]),
            ..Plant::default()
        };
        if !fails_some(&hub, &cases[..1]) {
            passed.push(name.clone());
        }
    }
    assert!(
        passed.is_empty(),
        "questions left out that passed: {passed:#?}"
    );
}

/// A quiet read, or a check, that answers a refusal in place of its own answer fails: no read of
/// Rust's builds an error where it is asked for none.
pub fn a_refusal_from_a_quiet_read_or_a_check_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let mut hub = open_hub(adapter);
    let asked = asked_by(&hub);
    let mut passed = Vec::new();
    let mut held = 0;
    let quiet = entries(&asked)
        .into_iter()
        .filter(|(n, _)| n.contains(": try_") || n.contains(": is_"));
    for (name, cases) in quiet {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let (tallied, seen) = (name.clone(), fired.clone());
        hub.plant = Plant {
            answer: Some(Box::new(move |at, answer| {
                if at == tallied && matches!(answer, Answer::Absent | Answer::Bool(_)) {
                    *answer = Answer::Refused(Port::planted());
                    seen.set(true);
                }
            })),
            ..Plant::default()
        };
        let all: Vec<_> = hub.cases().collect();
        let mut failed = false;
        for at in cases {
            failed = !run::judged(&hub, all[*at]).is_empty();
            if fired.get() {
                break;
            }
        }
        if failed && fired.get() {
            held += 1;
        } else if fired.get() {
            passed.push(name.clone());
        }
    }
    println!("{held} quiet reads and checks answered a refusal, each failed");
    assert!(
        passed.is_empty(),
        "quiet reads and checks that refused and passed: {passed:#?}"
    );
    assert!(held > 0, "no quiet read or check was planted");
}

/// A ranged read that reads from the larger text's start, or to its end, fails.
pub fn a_ranged_read_past_its_range_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let mut hub = open_hub(adapter);
    let asked = asked_by(&hub);
    let ranged: Vec<usize> = asked
        .iter()
        .filter(|(n, _)| n.contains("(a range of "))
        .flat_map(|(_, c)| c.iter().copied())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for reach in [Reach::FromStart, Reach::ToEnd] {
        hub.plant = Plant {
            reach: Some(reach),
            ..Plant::default()
        };
        assert!(fails_some(&hub, &ranged), "a read {reach:?} passed");
    }
}

/// Each figure the adapter states, moved, is a fault: the cases run, those a declaration skips,
/// a question asked, one left out and one added, and a question of a section.
pub fn the_figures_of_the_adapter_are_held(make: fn() -> Adapter) {
    let adapter = &make();
    let hub = open_hub(adapter);
    let line = run::run(&hub, true);
    assert!(
        run::figure_faults(&adapter.counts, &line).is_empty(),
        "{}",
        line.text()
    );
    let leak = |items: Vec<(&'static str, u64)>| -> &'static [(&'static str, u64)] {
        Box::leak(items.into_boxed_slice())
    };
    let skipped: Vec<(&'static str, u64)> = adapter.counts.skipped.to_vec();
    let asked: Vec<(&'static str, u64)> = adapter.counts.asked.to_vec();
    let mut moved = Vec::new();
    moved.push(Counts {
        run: adapter.counts.run + 1,
        ..adapter.counts.clone()
    });
    if let Some((name, n)) = skipped.first() {
        let mut s = skipped.clone();
        s[0] = (name, n + 1);
        moved.push(Counts {
            skipped: leak(s),
            ..adapter.counts.clone()
        });
    }
    if let Some((name, n)) = asked.first() {
        let mut a = asked.clone();
        a[0] = (name, n + 1);
        moved.push(Counts {
            asked: leak(a),
            ..adapter.counts.clone()
        });
        let mut a = asked.clone();
        a.remove(0);
        moved.push(Counts {
            asked: leak(a),
            ..adapter.counts.clone()
        });
        let mut a = asked.clone();
        a.push(("a question no run asks", 1));
        moved.push(Counts {
            asked: leak(a),
            ..adapter.counts.clone()
        });
        let mut a = asked.clone();
        a.push(("a question no run asks", 0));
        moved.push(Counts {
            asked: leak(a),
            ..adapter.counts.clone()
        });
    }
    for counts in &moved {
        assert!(
            !run::figure_faults(counts, &line).is_empty(),
            "the figures {counts:?} were held"
        );
    }
    assert!(
        moved.len() == 6,
        "the adapter states too few figures to move each"
    );
    let mut sections = Vec::new();
    for (heading, section) in &adapter.sections {
        if let Section::Asked(asked) = section {
            let mut a: Vec<(&'static str, u64)> = asked.to_vec();
            a[0].1 += 1;
            sections.push((*heading, Section::Asked(leak(a))));
        }
    }
    let other = Adapter { sections, ..make() };
    if !other.sections.is_empty() {
        assert!(
            !run::section_faults(&other, &line).is_empty(),
            "a moved section was held"
        );
    }
}

/// The figures each case's shape asks, counted from the cases and the adapter's entries alone,
/// are those the run asked.
pub fn the_figures_are_counted_from_the_cases(make: fn() -> Adapter) {
    let adapter = &make();
    let hub = open_hub(adapter);
    let line = run::run(&hub, true);
    let asked: BTreeMap<String, u64> = line
        .asked
        .iter()
        .filter(|(n, _)| !run::run_alone(n))
        .map(|(n, t)| (n.clone(), *t))
        .collect();
    let counted = run::counted(&hub);
    let names: BTreeSet<&String> = asked.keys().chain(counted.keys()).collect();
    let mut differ = Vec::new();
    for name in names {
        let (a, c) = (
            asked.get(name).copied().unwrap_or(0),
            counted.get(name).copied().unwrap_or(0),
        );
        if a != c {
            differ.push(format!("{name}: asked {a}, counted {c}"));
        }
    }
    assert!(differ.is_empty(), "the counts part: {differ:#?}");
    let _ = ALONE;
}

/// A case the adapter lists as a difference, where the port answers as the hub does, fails; the
/// other way, a difference the port answers otherwise than stated, is the reader's own test.
pub fn a_difference_where_the_port_answers_as_the_hub_fails(make: fn() -> Adapter) {
    let adapter = &make();
    let hub = open_hub(adapter);
    let passing = hub
        .cases()
        .find(|c| skipped_by(&hub, c).is_none() && run::judged(&hub, c).is_empty())
        .expect("a case that passes");
    let id: &'static str = Box::leak(passing.id.clone().into_boxed_str());
    let other = Adapter {
        differences: vec![Difference {
            id,
            gives: r#"{"refused": {"reason": "PLANTED"}}"#,
            why: "a difference planted",
        }],
        ..make()
    };
    let hub = open_hub(&other);
    let case = hub.cases().find(|c| c.id == id).expect("the case");
    let differs = run::judged(&hub, case);
    assert!(
        differs
            .iter()
            .any(|d| d.contains("answers as the hub does")),
        "a difference the port answers as the hub gave {differs:?}"
    );
    let _: Option<Line> = None;
}
