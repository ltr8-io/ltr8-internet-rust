//! The reader's own tests, which need no hub of the port's: the runner, the shared files, the
//! pin, the README's tables, and a made-up library of no formats read through a made-up hub.

use std::fs;
use std::path::Path;

use super::adapter::Unit;
use super::made_up::{self, MadeUpHub};
use super::readme::{bound_of, figure, read_readme};
use super::run;
use super::runner::{Run, Test, asked};
use super::suite::{Plant, open_hub_at, pin_in};

/// Every test of the reader's own, by its name.
pub const TESTS: [Test; 8] = [
    own(
        "the_runner_refuses_what_would_run_fewer_tests",
        the_runner_refuses_what_would_run_fewer_tests,
    ),
    own(
        "the_shared_files_name_no_library",
        the_shared_files_name_no_library,
    ),
    own(
        "the_pin_is_one_line_of_forty_hex",
        the_pin_is_one_line_of_forty_hex,
    ),
    own(
        "the_readme_s_figures_and_tables_are_read",
        the_readme_s_figures_and_tables_are_read,
    ),
    own("a_library_of_no_formats_fits", a_library_of_no_formats_fits),
    own(
        "an_index_in_another_unit_is_mapped",
        an_index_in_another_unit_is_mapped,
    ),
    own(
        "the_made_up_hub_at_another_commit_is_a_fault",
        the_made_up_hub_at_another_commit_is_a_fault,
    ),
    own(
        "the_hub_s_tool_runs_on_a_python_of_3_13",
        the_hub_s_tool_runs_on_a_python_of_3_13,
    ),
];

const fn own(name: &'static str, run: fn()) -> Test {
    Test {
        name,
        run: Run::Own(run),
    }
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

/// A filter, `--skip`, `--exact`, `--ignored` and `--include-ignored` each refuse the run; the
/// harness's other arguments are read.
pub fn the_runner_refuses_what_would_run_fewer_tests() {
    for words in [
        &["the_suite_passes"][..],
        &["--skip", "the_suite_passes"],
        &["--exact", "the_suite_passes"],
        &["--ignored"],
        &["--include-ignored"],
        &["--test-threads", "2", "suite"],
    ] {
        assert!(asked(&args(words)).is_err(), "{words:?} was taken");
    }
    let taken = asked(&args(&[
        "--test-threads=3",
        "-q",
        "--nocapture",
        "--color",
        "never",
    ]));
    let taken = taken.expect("the harness's arguments");
    assert_eq!((taken.threads, taken.quiet, taken.list), (3, true, false));
    assert!(asked(&args(&["--test-threads", "0"])).is_err());
    assert!(asked(&args(&["--list"])).expect("a list").list);
}

/// The words no shared file holds: each library's name, in each case and spelling a port gives
/// it, and words of their types. Each is given in two parts, so that this file holds none.
const LIBRARY_WORDS: [[&str; 2]; 19] = [
    ["date", "time"],
    ["date_", "time"],
    ["epoch", "_seconds"],
    ["uu", "id"],
    ["json", "pointer"],
    ["ire", "gex"],
    ["unicode", "-identifier"],
    ["unicode", "_identifier"],
    ["unicode", "-units"],
    ["unicode", "_units"],
    ["structured", "fields"],
    ["ltr8-", "bytes"],
    ["ltr8_", "bytes"],
    ["ltr8-", "http"],
    ["ltr8_", "http"],
    ["ltr8-", "internet"],
    ["ltr8_", "internet"],
    ["ltr8-", "number"],
    ["ltr8_", "number"],
];

/// Every shared file is ASCII, of lines of at most 100 columns, and names no library; the made-up
/// library's directory is the reader's own. The files are those of `tests/reader`.
pub fn the_shared_files_name_no_library() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/reader");
    let mut files = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            let entries = fs::read_dir(&path).expect("the shared files");
            stack.extend(entries.filter_map(Result::ok).map(|e| e.path()));
        } else {
            files.push(path);
        }
    }
    files.sort();
    let words: Vec<String> = LIBRARY_WORDS.iter().map(|w| w.concat()).collect();
    let mut faults = Vec::new();
    for path in &files {
        let name = path
            .strip_prefix(&dir)
            .unwrap_or(path)
            .display()
            .to_string();
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{name}: {e}"));
        for (n, line) in text.lines().enumerate() {
            if !line.is_ascii() {
                faults.push(format!("{name}:{}: a character outside ASCII", n + 1));
            }
            if line.chars().count() > 100 {
                faults.push(format!("{name}:{}: past 100 columns", n + 1));
            }
            let lower = line.to_ascii_lowercase();
            for word in &words {
                if lower.contains(word.as_str()) {
                    faults.push(format!("{name}:{}: the library word {word}", n + 1));
                }
            }
        }
    }
    println!("the shared files: {}", files.len());
    for path in &files {
        println!(
            "    tests/reader/{}",
            path.strip_prefix(&dir).unwrap_or(path).display()
        );
    }
    assert!(faults.is_empty(), "the shared files: {faults:#?}");
    assert!(files.len() > 10, "too few shared files: {files:?}");
}

/// The pin is the one line `NAME="<40 hex>"` of a script, by any name a port gives its line;
/// none, two, a short one and one of another name are each refused.
pub fn the_pin_is_one_line_of_forty_hex() {
    let pin = "0123456789abcdef0123456789abcdef01234567";
    let script = format!("#!/bin/sh\nset -eu\nNAME_PIN=\"{pin}\"\nOTHER_PIN=\"{pin}\"\n");
    assert_eq!(pin_in(&script, "fetch.sh", "NAME_PIN").as_deref(), Ok(pin));
    assert_eq!(pin_in(&script, "fetch.sh", "OTHER_PIN").as_deref(), Ok(pin));
    let upper = script.replace("abcdef", "ABCDEF");
    assert_eq!(pin_in(&upper, "fetch.sh", "NAME_PIN").as_deref(), Ok(pin));
    let two = format!("{script}NAME_PIN=\"{pin}\"\n");
    for (text, name) in [
        (script.as_str(), "HUB_PIN"),
        (two.as_str(), "NAME_PIN"),
        ("NAME_PIN=\"0123\"\n", "NAME_PIN"),
        (
            "NAME_PIN=0123456789abcdef0123456789abcdef01234567\n",
            "NAME_PIN",
        ),
        (
            "  NAME_PIN=\"0123456789abcdef0123456789abcdef01234567\"\n",
            "NAME_PIN",
        ),
    ] {
        assert!(
            pin_in(text, "fetch.sh", name).is_err(),
            "{text:?} gave a pin of {name}"
        );
    }
}

/// A figure is read as the hub's tool reads it, `128 MiB` among them; a limit's bound, a table of
/// one row, and two tables under one heading are read.
pub fn the_readme_s_figures_and_tables_are_read() {
    assert_eq!(figure("128 MiB"), Some(128 * 1024 * 1024));
    assert_eq!(figure("16 MiB"), Some(16 * 1024 * 1024));
    assert_eq!(figure("64 KiB"), Some(64 * 1024));
    assert_eq!(figure("1,481"), Some(1481));
    assert_eq!(figure("6,932"), Some(6932));
    for wrong in ["1,48", "", "12 GiB", "a", "1,4811", ",481"] {
        assert_eq!(figure(wrong), None, "{wrong:?} was read");
    }
    assert_eq!(
        bound_of("2^63 - 1"),
        Some((i128::from(i64::MAX), i128::from(i64::MAX)))
    );
    assert_eq!(
        bound_of("-2^31 to 2^31 - 1"),
        Some((-(1 << 31), (1 << 31) - 1))
    );
    assert_eq!(bound_of("nine digits"), Some((9, 9)));
    let one_row = made_up::README.replace(
        "| `INVALID_START` | `utf8-text` | an octet begins no sequence | that octet |\n\
         | `TRUNCATED` | `utf8-text` | the octets end inside a sequence | the sequence's first \
         octet |\n",
        "",
    );
    let readme = read_readme(Some(&one_row)).expect("a README of a table of one row");
    assert_eq!(
        readme.tabled["reason"].iter().collect::<Vec<_>>(),
        ["DIGIT"]
    );
    let two_tables = made_up::README.replace(
        "| `DIGIT` | `digit-free` | a digit, where the text is to hold none | that character |\n",
        "\nAnd of the other function:\n\n| Reason | Format | What is wrong | `index` |\n\
         |---|---|---|---|\n\
         | `DIGIT` | `digit-free` | a digit, where the text is to hold none | that character |\n",
    );
    assert_ne!(two_tables, made_up::README);
    let readme = read_readme(Some(&two_tables)).expect("a README of two tables under a heading");
    let reasons: Vec<&String> = readme.tabled["reason"].iter().collect();
    assert_eq!(reasons, ["DIGIT", "INVALID_START", "TRUNCATED"]);
    let total = made_up::README.replace("| Total | 10 |", "| Total | 11 |");
    assert!(
        read_readme(Some(&total)).is_err(),
        "a total the rows do not sum to was read"
    );
}

/// A library of no formats, whose functions are its formats, is read whole through a made-up hub
/// and passes: its README of no limit and no writer's reason, its cases of counts, booleans,
/// texts and refusals, and its functions held as the crate's exports.
pub fn a_library_of_no_formats_fits() {
    let hub = MadeUpHub::new(None);
    let adapter = made_up::adapter(&hub, Unit::Utf16);
    let opened = open_hub_at(&adapter, &hub.root(), Plant::default(), None);
    let line = run::run(&opened, true);
    println!("{}", line.text());
    assert!(line.ok(), "the made-up hub: {}", line.text());
    assert_eq!((line.cases, line.run, line.passed), (10, 10, 10));
}

/// The index a port counts in UTF-16 units, stated so, is mapped to the hub's code points; the
/// same index stated in octets, or in code points, fails the case whose text holds a character
/// above U+FFFF before it.
pub fn an_index_in_another_unit_is_mapped() {
    let hub = MadeUpHub::new(None);
    for wrong in [Unit::Octets, Unit::CodePoints] {
        let adapter = made_up::adapter(&hub, wrong);
        let opened = open_hub_at(&adapter, &hub.root(), Plant::default(), None);
        let line = run::run(&opened, false);
        assert!(
            line.failed.contains_key("refusals.digit-free.1"),
            "the index stated in {wrong:?} passed: {}",
            line.text()
        );
    }
}

/// The made-up hub, its README changed after its commit, or its checkout at another commit than
/// the made-up port's pin, is a fault, and skips nothing.
pub fn the_made_up_hub_at_another_commit_is_a_fault() {
    let hub = MadeUpHub::new(None);
    let adapter = made_up::adapter(&hub, Unit::Utf16);
    let readme = hub.root().join("conformance/cases/README.md");
    fs::write(&readme, format!("{}\n", made_up::README)).expect("the README");
    let opened = open_hub_at(&adapter, &hub.root(), Plant::default(), None);
    assert!(
        !opened.faults.is_empty(),
        "a changed checkout gave no fault"
    );
    let other = MadeUpHub::new(Some(
        &made_up::README.replace("made-up library", "made-up library of another commit"),
    ));
    let opened = open_hub_at(&adapter, &other.root(), Plant::default(), None);
    assert!(
        opened
            .faults
            .iter()
            .any(|f| f.contains(", and the pin is ")),
        "another commit gave {:?}",
        opened.faults
    );
}

/// The hub's tool runs on the Python the variable names, or `python3`; one older than 3.13 is
/// refused, so that a test that asks the tool fails and skips nothing.
pub fn the_hub_s_tool_runs_on_a_python_of_3_13() {
    let python = super::tool::python().unwrap_or_else(|why| panic!("{why}"));
    assert!(!python.is_empty());
    let dir = super::tool::TempDir::new("old-python");
    let old = dir.path.join("python");
    fs::write(&old, "#!/bin/sh\necho 3.12\n").expect("an old python");
    let made = std::process::Command::new("chmod")
        .arg("755")
        .arg(&old)
        .status();
    assert!(made.is_ok_and(|s| s.success()));
    let refused = super::tool::python_named(Some(old.to_string_lossy().into_owned()));
    assert!(
        refused.is_err_and(|why| why.contains("3.13")),
        "a Python of 3.12 was taken"
    );
}
