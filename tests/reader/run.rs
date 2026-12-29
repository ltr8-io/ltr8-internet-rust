//! A run of the suite: each case judged, the questions it asked held to what its shape asks, the
//! figures held to the adapter's, and the line that reports it all.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use super::adapter::{Adapter, Counts, Section};
use super::suite::{ANSWERS, Case, Hub, skipped_by};

/// What the reader asked: of the case judged, and over the run.
#[derive(Default, Debug)]
pub struct Tally {
    pub case: BTreeMap<String, u64>,
    pub run: BTreeMap<String, u64>,
}

impl Tally {
    pub fn note(&mut self, name: &str) {
        *self.case.entry(name.to_string()).or_default() += 1;
        *self.run.entry(name.to_string()).or_default() += 1;
    }
}

/// The names the run notes that no shape asks: what it found it could not hold.
pub fn run_alone(name: &str) -> bool {
    ALONE.iter().any(|alone| name.ends_with(alone))
}

/// The ends of the names the run notes alone: how the ASCII of each refused text was held.
pub const ALONE: [&str; 3] = [
    ": held by no altered read",
    ": held by an altered read",
    ": nothing to alter",
];

/// The words of a panic.
pub fn panic_words(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "a panic of no words".to_string()
    }
}

/// Every difference of one case, and every question its shape asks that the reader did not ask,
/// or asked other times: the tally held both ways, by its times.
pub fn judge_case(hub: &Hub, case: &Case) -> Vec<String> {
    let Some(format) = hub.adapter.format(&case.format) else {
        return vec![format!("no format of the adapter is {}", case.format)];
    };
    hub.tally.borrow_mut().case.clear();
    let judged = catch_unwind(AssertUnwindSafe(|| format.judge(hub, case)));
    let mut out = match judged {
        Ok(out) => out,
        Err(payload) => {
            return vec![format!(
                "the judge panicked: {}",
                panic_words(payload.as_ref())
            )];
        }
    };
    let asked: BTreeMap<String, u64> = hub
        .tally
        .borrow()
        .case
        .iter()
        .filter(|(n, _)| !run_alone(n))
        .map(|(n, t)| (n.clone(), *t))
        .collect();
    let shape = match catch_unwind(AssertUnwindSafe(|| format.required(hub, case))) {
        Ok(shape) => shape,
        Err(payload) => {
            out.push(format!(
                "the shape's count panicked: {}",
                panic_words(payload.as_ref())
            ));
            return out;
        }
    };
    if hub.on("the tally is the shape's") {
        for (name, times) in &shape {
            let got = asked.get(name).copied().unwrap_or(0);
            if got < *times {
                out.push(format!(
                    "the shape asks {name} {times} times, and the reader asked it {got}"
                ));
            }
        }
        for (name, got) in &asked {
            let times = shape.get(name).copied().unwrap_or(0);
            if *got > times {
                out.push(format!(
                    "the reader asked {name} {got} times, and the shape asks it {times}"
                ));
            }
        }
    }
    out
}

/// A case judged as the run judges it: against its stated answer, or, where the adapter lists it
/// as a difference, against the port's answer, and then against the case's own, which must fail.
pub fn judged(hub: &Hub, case: &Case) -> Vec<String> {
    let Some(difference) = hub.adapter.differences.iter().find(|d| d.id == case.id) else {
        return judge_case(hub, case);
    };
    if judge_case(hub, case).is_empty() && hub.on("a difference is held both ways") {
        return vec!["listed as a difference, and the port answers as the hub does".to_string()];
    }
    let gives: serde_json::Value = match serde_json::from_str(difference.gives) {
        Ok(gives) => gives,
        Err(error) => return vec![format!("the difference states no JSON: {error}")],
    };
    let mut stated = case.clone();
    stated.refused = gives.get("refused").and_then(|r| r.as_object().cloned());
    stated.accepted = gives.get("accepted").cloned();
    stated.written = gives
        .get("written")
        .and_then(|w| super::json::text_of(w).ok());
    judge_case(hub, &stated)
        .into_iter()
        .map(|d| format!("listed as a difference, and answers otherwise than stated: {d}"))
        .collect()
}

/// The suite's line: what the run read and judged, and what it found.
#[derive(Clone, Debug, Default)]
pub struct Line {
    pub commit: String,
    pub files: usize,
    pub cases: u64,
    pub run: u64,
    pub passed: u64,
    pub failed: BTreeMap<String, Vec<String>>,
    pub differences: u64,
    pub skipped: BTreeMap<String, u64>,
    pub faults: Vec<String>,
    pub asked: BTreeMap<String, u64>,
    pub notes: Vec<String>,
}

impl Line {
    pub fn ok(&self) -> bool {
        self.failed.is_empty() && self.faults.is_empty()
    }

    pub fn text(&self) -> String {
        let skipped = if self.skipped.is_empty() {
            "none".to_string()
        } else {
            self.skipped
                .iter()
                .map(|(n, c)| format!("{n} {c}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut lines = vec![format!(
            "the suite of {}: {} files, {} cases, {} run, {} passed, {} failed, {} listed as \
             differences; skipped: {skipped}; {} faults",
            self.commit,
            self.files,
            self.cases,
            self.run,
            self.passed,
            self.failed.len(),
            self.differences,
            self.faults.len()
        )];
        lines.extend(self.faults.iter().map(|f| format!("fault: {f}")));
        for (id, differs) in &self.failed {
            for d in differs.iter().take(8) {
                lines.push(format!("failed: {id}: {d}"));
            }
            if differs.len() > 8 {
                lines.push(format!("failed: {id}: and {} more", differs.len() - 8));
            }
        }
        lines.extend(self.notes.iter().map(|n| format!("note: {n}")));
        lines.join("\n")
    }

    /// The figures of the run as an adapter states them, to paste.
    pub fn counts_text(&self) -> String {
        let mut out = format!(
            "//! The figures of a run of the hub's suite at its pin, as the reader counts them.\n\n\
             use crate::reader::adapter::Counts;\n\n\
             /// The cases judged, those each declaration skips, and each question asked.\n\
             pub const COUNTS: Counts = Counts {{\n    run: {},\n    skipped: &[\n",
            self.run
        );
        for (name, n) in &self.skipped {
            out.push_str(&format!("        ({name:?}, {n}),\n"));
        }
        out.push_str("    ],\n    asked: &[\n");
        for (name, n) in &self.asked {
            out.push_str(&format!("        ({name:?}, {n}),\n"));
        }
        out.push_str("    ],\n};\n");
        out
    }
}

/// Judges every case of the hub that no declaration skips, and reports. A run of some of the
/// cases alone (`whole` false) holds nothing that only every case could clear: the figures, the
/// surface, the differences listed and the questions of the README's own sections.
pub fn run(hub: &Hub, whole: bool) -> Line {
    let adapter = hub.adapter;
    let mut line = Line {
        commit: hub
            .commit
            .clone()
            .unwrap_or_else(|| "no commit".to_string()),
        files: hub.families.len(),
        faults: hub.faults.clone(),
        ..Line::default()
    };
    hub.tally.borrow_mut().run.clear();
    for family in &hub.families {
        line.faults.extend(
            family
                .faults
                .iter()
                .map(|f| format!("{}: {f}", family.name)),
        );
        for case in &family.cases {
            line.cases += 1;
            if let Some(skip) = skipped_by(hub, case) {
                *line.skipped.entry(skip.to_string()).or_default() += 1;
                continue;
            }
            line.run += 1;
            let differs = judged(hub, case);
            if adapter.differences.iter().any(|d| d.id == case.id) {
                line.differences += 1;
            }
            if differs.is_empty() {
                line.passed += 1;
            } else {
                line.failed.insert(case.id.clone(), differs);
            }
        }
    }
    line.asked = hub.tally.borrow().run.clone();
    if whole && hub.readme.is_some() && hub.whole() {
        for difference in &adapter.differences {
            if !hub.cases().any(|c| c.id == difference.id) {
                line.faults.push(format!(
                    "the adapter lists {} as a difference, and the suite has no such case",
                    difference.id
                ));
            }
        }
        line.faults.extend(figure_faults(&adapter.counts, &line));
        line.faults.extend(section_faults(adapter, &line));
        line.faults.extend(super::surface::surface_faults(hub));
    }
    line.notes = notes(hub, &line);
    line
}

/// Where the questions the adapter states of a section of the README were asked other times
/// than it states.
pub fn section_faults(adapter: &Adapter, line: &Line) -> Vec<String> {
    let mut faults = Vec::new();
    for (heading, stated) in &adapter.sections {
        if let Section::Asked(asked) = stated {
            for (name, times) in *asked {
                let got = line.asked.get(*name).copied().unwrap_or(0);
                if got != *times {
                    faults.push(format!(
                        "the run asked {name}, of the section {heading}, {got} times, and the \
                         adapter states {times}"
                    ));
                }
            }
        }
    }
    faults
}

/// Where a run's figures are not the adapter's: the cases run, those each declaration skips, and
/// each question asked, exactly.
pub fn figure_faults(counts: &Counts, line: &Line) -> Vec<String> {
    let mut faults = Vec::new();
    if line.run != counts.run {
        faults.push(format!(
            "the run judged {} cases, and the adapter states {}",
            line.run, counts.run
        ));
    }
    let skipped: BTreeMap<String, u64> = counts
        .skipped
        .iter()
        .map(|(n, c)| (n.to_string(), *c))
        .collect();
    if skipped != line.skipped {
        faults.push(format!(
            "the run skipped {:?}, and the adapter states {:?}",
            line.skipped, skipped
        ));
    }
    let stated: BTreeMap<String, u64> = counts
        .asked
        .iter()
        .map(|(n, c)| (n.to_string(), *c))
        .collect();
    let names: std::collections::BTreeSet<&String> =
        stated.keys().chain(line.asked.keys()).collect();
    for name in names {
        let got = line.asked.get(name).copied().unwrap_or(0);
        let want = stated.get(name).copied().unwrap_or(0);
        if got != want {
            faults.push(format!(
                "the run asked {name} {got} times, and the adapter states {want}"
            ));
        }
    }
    for (name, n) in counts.skipped.iter().chain(counts.asked) {
        if *n == 0 {
            faults.push(format!(
                "the adapter states {name} 0 times: a figure of 0 is no figure, and is left out"
            ));
        }
    }
    faults
}

/// The figures counted from the cases and the adapter's entries alone, asking no question of the
/// library but the reads that give a value read again: what each case's shape asks.
pub fn counted(hub: &Hub) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for case in hub.cases() {
        if skipped_by(hub, case).is_some() {
            continue;
        }
        let Some(format) = hub.adapter.format(&case.format) else {
            continue;
        };
        let mut shapes = vec![format.required(hub, case)];
        if let Some(difference) = hub.adapter.differences.iter().find(|d| d.id == case.id) {
            let gives: serde_json::Value =
                serde_json::from_str(difference.gives).unwrap_or_default();
            let mut stated = case.clone();
            stated.refused = gives.get("refused").and_then(|r| r.as_object().cloned());
            stated.accepted = gives.get("accepted").cloned();
            stated.written = gives
                .get("written")
                .and_then(|w| super::json::text_of(w).ok());
            shapes.push(format.required(hub, &stated));
        }
        for shape in shapes {
            for (name, times) in shape {
                *out.entry(name).or_default() += times;
            }
        }
    }
    out
}

/// What the adapter leaves unset or unasked, each a line a reader of the run can check: first,
/// under `NOT HELD`, what no reader can hold, for the port's assessor to read against the hub's
/// README and its capability declarations.
pub fn notes(hub: &Hub, line: &Line) -> Vec<String> {
    let adapter = hub.adapter;
    let mut claimed: Vec<String> = Vec::new();
    for (heading, section) in &adapter.sections {
        if let Section::Nothing(why) = section {
            claimed.push(format!("NOT HELD: the section {heading}: {why}"));
        }
    }
    for (name, times) in &line.asked {
        let unheld = ["held by no value: ", "held by no format: ", "declined by "]
            .iter()
            .any(|w| name.contains(w));
        if unheld {
            claimed.push(format!("NOT HELD: {name}, {times} times"));
        } else if let Some(format) = name.strip_suffix(ALONE[0]) {
            let of = |end: &str| {
                line.asked
                    .get(&format!("{format}{end}"))
                    .copied()
                    .unwrap_or(0)
            };
            claimed.push(format!(
                "NOT HELD: {name}, {times} times, of {} refusals of a read; {} by an altered read, \
                 and {} with nothing to alter",
                times + of(ALONE[1]) + of(ALONE[2]),
                of(ALONE[1]),
                of(ALONE[2]),
            ));
        }
    }
    for f in &adapter.formats {
        claimed.extend(
            f.notes()
                .into_iter()
                .filter(|n| n.starts_with("NOT HELD: ")),
        );
    }
    for (name, why) in &adapter.debug_by_hand {
        claimed.push(format!(
            "NOT HELD: the Debug of {name} is written by hand, so no hold reaches a field it \
             leaves out: {why}"
        ));
    }
    claimed.push(
        "NOT HELD: a field of a type of another crate within a refusal is read through its own \
         Debug, which the reader does not hold derived"
            .to_string(),
    );
    claimed.push(
        "NOT HELD: the ASCII of an input is held through a read of the text altered; where no \
         altered read gives the same refusal, as of a write of a value, its runs of ASCII are \
         held whole and not in part"
            .to_string(),
    );
    let mut out = Vec::new();
    if !claimed.is_empty() {
        out.push(format!(
            "NOT HELD: {} claims of the adapter and questions the run could not hold; an \
             assessor reads each against the hub's README and its capability declarations:",
            claimed.len()
        ));
        out.extend(claimed);
    }
    for (name, why) in &adapter.declared {
        let answer = if ANSWERS.contains(name) {
            ", a capability of an answer"
        } else {
            ""
        };
        out.push(format!("declared {name}{answer}: {why}"));
    }
    for f in &adapter.formats {
        out.extend(
            f.notes()
                .into_iter()
                .filter(|n| !n.starts_with("NOT HELD: ")),
        );
    }
    for (name, why) in &adapter.set_aside {
        out.push(format!("the item {name} is set aside: {why}"));
    }
    for (key, heading) in &adapter.untabled {
        out.push(format!("the {key} is stated in prose, under {heading}"));
    }
    for (format, name, why) in &adapter.uncased {
        out.push(format!("{format}: no case states {name}: {why}"));
    }
    if let Some(readme) = &hub.readme {
        for (reason, why) in &readme.no_case {
            out.push(format!("the writer's reason {reason} has no case: {why}"));
        }
    }
    for (heading, section) in &adapter.sections {
        if let Section::Asked(asked) = section {
            let asked: Vec<String> = asked
                .iter()
                .map(|(n, t)| format!("{n} {t} times"))
                .collect();
            out.push(format!(
                "the section {heading} is asked through {}",
                asked.join(", ")
            ));
        }
    }
    for (note, test) in &adapter.port_tests {
        out.push(format!("the port's own test {test} holds {note}"));
    }
    out
}
