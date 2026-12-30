# ltr8-internet — network identifiers

A Rust library that reads URI and IRI references, URI Templates, IP addresses and networks, EUI
addresses, host names by IDNA2008, hosts with ports, mailboxes and Punycode, strictly.

Every type is read and written by a format. `src/address.rs`, `network.rs` and `eui.rs` are the
formats of addresses, networks and EUIs, `src/sink.rs` the sealed sinks a format writes to,
`src/iri.rs` and `template.rs` the formats of references and templates, `host_name.rs`, `host.rs`
and `host_port.rs` of names, hosts and ports, `idna.rs` and `punycode.rs` the labels of a name
(`idna.rs` makes public `idna_property`, `idna_unicode_version`, `idna_character_violation`,
`idna_has_right_to_left` and `idna_bidi_violation`), `mailbox.rs` of mailboxes, `text.rs` the
decoder of octets, and `error.rs` the shape of every refusal. `examples/search.rs` searches for the
dearest text of each format and `examples/idna_table.rs` and `examples/sizes.rs` print tables.

`README.md` is the account a consumer reads.

This repository is the Rust port of the ltr8-internet project, one library in several languages,
managed from its hub, `../ltr8-internet`
([ltr8-io/ltr8-internet](https://github.com/ltr8-io/ltr8-internet)). The hub holds what every port
shares:

- the issues, for every port: this repository takes none and keeps no list of outstanding work;
- `conformance/` — the suite that says the ports agree;
- `docs/surface.md` — each question's name in each language;
- `docs/differences.md` — the differences that are deliberate;
- `docs/adding-a-port.md` — what a new port does.

Five rules are the project's:

- **No port is the reference.** The standards are. Where two ports differ is settled by reading the
  standard, and never by what another port answers. What the hub does not answer is asked there.
- **The value's type is the language's, where it has one.** An address is `core::net`'s. A network,
  a name, a reference, a template and a mailbox have no type in Rust, so they are the library's.
- **A read refuses with a typed error** that carries a stable reason and an index of bytes, or the
  option broken, and a format's write refuses with the error its read gives, a write of a value or
  of parts refused as the read of the text it would have appended, with the read's index into that
  text (the write rule, below). The index counts bytes from the start of the text given, a slice's
  start for a range, and `None` means the reason names no place. They are the contract between
  ports; the message is this port's own. No read panics and none returns a value for a text that is
  wrong.
- **A change starts from an issue at the hub**, which a commit and a pull request name as
  `Refs ltr8-io/ltr8-internet#N` and never close. No issue is opened here.
- **The ports agree on `MAJOR.MINOR`, and the patch is this port's own.** `Cargo.toml` holds the
  version last agreed for release; publishing is the owner's act (Releasing).

## Build

**This list is the CI job, in order** (`.github/workflows/ci.yml`).

```bash
./scripts/fetch-references.sh    # the hub's suite, at its pinned commit
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo build --locked --target thumbv7m-none-eabi    # a target with no standard library
./scripts/test-lowest.sh    # the tests, on the oldest dependencies that Cargo.toml admits
cargo run --locked --release --example idna_table > idna.txt
python3 -I scripts/check-idna-table.py idna.txt .references/hubs/ltr8-internet/conformance/tools
cargo run --locked --release --example search -- 2.5    # the dearest text of each format
```

CI runs the job on Rust 1.85, the oldest `Cargo.toml` admits, and on the newest released. The
toolchains come from the `rustup` on the runner, and no action is used but the checkout and the
Python 3.13 that the hub's tool needs, which `LTR8_HUB_TOOLS_PYTHON` names to the tests.

The suite is pinned by its commit in `scripts/fetch-references.sh`, and moving it is a change like
any other. **A suite that is not fetched fails the tests**, and is never skipped.
`LTR8_HUB_INTERNET` names another checkout of the hub. The suite is read by the shared reader of
case format version 3, `tests/reader/`, copied byte for byte from ltr8-io/ltr8-datetime-rust and
never edited here, through this port's adapter, `tests/hub/adapter.rs`. The reader's own tests
plant wrong answers in a copy of the suite and fail unless it finds each
(`each_plant_of_the_hub_s_tool_fails` and the rest). Its target, `hub`, runs every test or none,
so `cargo test <filter>` fails there: filter one target, as `cargo test --lib <filter>`.
`LTR8_WRITE_COUNTS=tests/hub/counts.rs cargo test --test hub` writes the figures after a change,
which the run then holds exactly. The hub's tool runs on the Python that `LTR8_HUB_TOOLS_PYTHON`
names, or `python3`, which must be 3.13 or later. The tests build at `opt-level = 1`, by
`[profile.test]` in `Cargo.toml`, which changes no build that a dependent of the crate makes.

**The dependency.** `ltr8-unicode-identifier` is the released `1.1` and `ltr8-unicode-units` the
released `1.0`, both from crates.io. The test of the dependencies allows those crates and what they
bring, `unicode-normalization`, `tinyvec` and `tinyvec_macros`, and nothing else.

**Time and memory are searched for, and no test holds a clock.** `examples/search.rs` tries shapes
of text for each format, prints time and the peak of memory as a multiple of the text's octets, and
asserts a bound on memory, that the shape it names is the dearest it tried (within a tolerance) and
that cost per octet does not grow between sizes. Run it again before the README's figures change.
`scripts/section-sums.py` sums the sections of a release `rlib` for the README's sizes.

`Cargo.lock` is committed, so that a dependency's new version breaks no build here.

## A change

All work goes through a pull request: a branch off `main`, a pull request against `main`, and
nothing committed to `main` directly. A pull request of code is reviewed by someone who did not
write it. Whoever writes a change does not merge it.

Before a pull request, run these and report the results:

1. **The CI job, every step and in its order** (Build), on both versions of Rust. Count the tests
   that ran, and the suite's cases.
2. **A fix's test fails without the fix.** Undo the change in a copy, run the new test, watch it
   fail.
3. **Comments in every edited file say why, never what** (Conventions).
4. **`README.md` and `CHANGELOG.md` say what the library now does**, where a caller can see it.
5. **Each invariant below still names the test that holds it**, and each is broken once, in a copy,
   to see that test fail.
6. **A change to the surface** is a change to the hub's `docs/surface.md` too.

A commit ends with `Refs ltr8-io/ltr8-internet#N`, then the co-author line. CI is matched to the
head commit: `gh run list --commit "$(git rev-parse HEAD)"`.

## Releasing

A release waits for the owner's word, and publishing is the owner's own act. A published version is
permanent: crates.io makes a version public at once and holds nothing for a review, and a yank
stops new dependents and deletes nothing. So the owner approves before it is published:

1. **ltr8-unicode-identifier is released first.** crates.io refuses a crate with a git dependency,
   so this crate names ltr8-unicode-identifier by its released version, in `Cargo.toml` and
   `Cargo.lock`, and the test that holds the dependencies (`tests/surface.rs`) follows it.
2. **The change that sets the version** (`release/X.Y.Z`) sets it in `Cargo.toml` and
   `Cargo.lock`, removes `publish = false` and the comment above it, gives the changelog's section
   its version and day, and puts the install line in the README in place of "Nothing is released
   yet".
3. **CI is green for its merge commit on `main`**, matched by SHA:
   `gh run list --commit "$(git rev-parse HEAD)"`. That commit is tagged `vX.Y.Z`, on the owner's
   word.
4. **The owner reviews `cargo package --list`**, which names the files of the archive, and the
   archive itself in `target/package/`, which `cargo package --locked` writes.
5. **From the tagged merge commit, the owner runs `cargo publish --locked` by hand** with a token
   of their own. crates.io has no pending publisher, so the first version cannot be published by a
   workflow, and nothing but publishing takes the name.
6. **Trusted publishing and `release.yml`**, on a pushed tag `v*`, follow for the second version,
   as `docs/port-setup.md` of ltr8-io-standards lists under Rust, Release.

## Conventions

- Two dependencies, ltr8-unicode-units and ltr8-unicode-identifier, and `serde_json` the only
  dev-dependency, at 1.0.30, the oldest that is tested. `#![no_std]` with `alloc`, and no unsafe
  code, which `src/lib.rs` forbids by a line a test requires
  (`the_library_forbids_unsafe_code_by_its_own_line`). `Cargo.toml` denies it elsewhere, and
  `tests/allocations.rs` alone allows it, for an allocator that counts.
- **A comment says why, never what.** Present tense, current contract: no dates, no "used to", no
  "no longer".
- A behaviour is pinned by a test that asserts results exactly: the whole answer.
- No literal control, BOM, NEL, LS or PS character in source or tests: an escape.
- Prose wraps at 100 columns, tables and URLs apart. `rustfmt` wraps no comment, so the length of
  one is checked by hand.
- Every public type has `Debug`, which `Cargo.toml`'s lint holds. Every public enum is
  `#[non_exhaustive]`, with a `compile_fail` doctest beside a twin that compiles.
- **Host names are judged by ltr8-unicode-identifier alone**: the library holds no table of
  Unicode. Its General_Category, Bidi_Class, Joining_Type, Script and Virama come from there.

## Invariants

Each is easy to break silently; the test that holds it is named.

- **Every case of the hub's suite runs and passes, but the 148 of a capability the port lacks**
  (the 123 of `lone_surrogates`, the 5 of `NOT_UNICODE` among them, and the 25 of
  `other_family_network`). The figures of the run are `tests/hub/counts.rs`, held by the reader
  (`the_figures_of_the_adapter_are_held`). The cases of an option no Rust type holds are counted
  by cause. A suite not fetched or at another commit fails
  (`a_checkout_at_another_commit_or_none_is_a_fault`), and a wrong answer is found
  (`each_plant_of_the_hub_s_tool_fails`).
- **What the adapter leaves to a test of the port is held there**, and a wrong answer of each
  fails that test alone: `host_bits_are_zero`, `contains`, `contains_network`, `overlaps` and
  `halves` of a network (`tests/second_reading.rs`), the three questions about a label and
  `IdnaBidiRule` (`tests/idna_questions.rs`), and `idna_property`, `IdnaProperty` and
  `idna_unicode_version`, which is ltr8-unicode-identifier's version
  (`the_idna_property_of_a_character_and_the_version_are_asked`).
- **The length is judged first, in code points**, each ill-formed subpart of UTF-8 one, by
  ltr8-unicode-units: a reference and a template at 8,192 and 65,536, a mailbox at 1,024 and 8,192
  and Punycode at 256. A label of 63, a host name of 253 and a local part of 64 stay octets
  (`tests/limits.rs`, five tests, each at its size and one more, with characters of two, three and
  four octets and the subparts `E2 82` and `F0 9F 98`).
- **A read of a host name keeps one allocation, of exactly the size it keeps**, and a template, a
  reference and a mailbox the text and nothing more; a refusal and each check allocate nothing
  (`tests/allocations.rs`, which counts allocations and bytes exactly). Of a host name, that is
  promised for a name whose labels NFC's quick check settles, Yes or No; a label it leaves open may
  take the heap, since the NFC check of the released ltr8-unicode-identifier keeps four characters
  on the stack. The exact condition is that crate's and is not promised: `HostNameFormat`'s doc,
  Allocation, gives examples, and `a_run_of_combining_marks_is_the_one_allocation_of_a_check` holds
  the promise over generated names.
- **A refusal holds nothing of the text**: each message and each `Debug` is compared whole
  (`a_refusal_shows_nothing_of_the_text`, `a_refusal_says_its_reason_and_its_place`,
  `every_reason_and_every_option_has_a_name_of_its_own`).
- **Formats of the same options once resolved are equal, hash alike and answer every
  text alike**,
  and an option at its default is held as one left out (`tests/options.rs`). Lists of networks are
  held as sets: sorted, the wider kept where two start together, and sibling halves joined into
  their parent except in the `within` of a network format, where a network is no subnet of either
  half of itself
  (`the_halves_of_a_network_are_the_network_where_the_option_asks_for_overlap_or_an_address`,
  `a_network_that_another_holds_is_dropped_whichever_starts_with_it`).
- **The reads of one format agree**: `read`, `read_str`, `read_value`, each `try_` form and
  `is_valid`, on every case of the suite (`asks!` in `tests/hub/adapter.rs`), and of a text, its
  octets and a slice, an index counting from the slice's start
  (`every_read_of_a_text_octets_and_a_slice_answers_alike`, `the_text_as_given_is_the_callers_own`).
- **The write rule**: what a format reads it writes, by value and by parts, into a `String` and a
  `Vec<u8>`, in its one spelling, which reads back to the same value; a write refuses what the read
  refuses, with the same error, a write of a value or of parts as the read of the text it would have
  appended, with the index into that text
  (`a_write_of_a_value_is_refused_as_the_read_of_the_text_it_would_have_written`), and a refused
  write appends nothing; `write_str` writes the text as given where `read_str` reads it
  (`what_a_format_reads_it_writes`,
  `what_a_host_name_host_mailbox_reference_or_template_format_reads_it_writes`,
  `a_refused_write_writes_nothing_and_answers_as_the_read`,
  `a_refused_write_of_a_name_or_a_reference_writes_nothing_and_answers_as_the_read`, each accepted
  and each constraint case of the suite in `tests/hub`). A value function's parts are what a write
  by parts takes back, of a host and of a host and port. A mailbox, a reference and a template are
  written as their text, held to the format's options. What no value holds is `Unwritable`: an EUI
  past its width, a prefix length past the address's (`an_eui_of_another_width_is_unwritable`).
- **The four options that narrow a read refuse as syntax, each in its place**: `refuse_idn`,
  `refuse_no_port`, `refuse_relative` and `refuse_fragment`, false where unset, at the edges the
  hub's cases name, beside the format without them
  (`the_four_options_refuse_as_syntax_in_the_order_of_the_reasons`), and a write of a host and
  port judges them before its bounds
  (`a_write_of_a_host_and_port_judges_the_options_in_the_order_of_the_read`).
- **A format's accessors rebuild it**: a format built again from them is equal
  (`a_format_built_again_from_its_accessors_is_equal`, and each format of the suite in
  `tests/hub`), and a caller binds one read and one write a type, its own through `read_value` and
  `write_parts`, with its own error made at the call (`tests/tie.rs`).
- **The rules the suite leaves to the library are each held by a text of its own**: ZWNJ before a
  right-joining letter, Bidi rules 5 and 6, Punycode overflow, and the first-use order of the names
  of a template past 20 (`tests/idna_rules.rs`).
- **The answers about a label agree with the read of a host name**: `idna_character_violation`,
  `idna_has_right_to_left` and `idna_bidi_violation`, over random labels, A-labels, names of two
  labels and octets that are no UTF-8 (`tests/idna_questions.rs`).
- **A refusal of octets that are no UTF-8 shows nothing of them**, no `U+` name, escape or
  replacement character (`a_refusal_of_ill_formed_octets_shows_nothing_of_them`).
- **A length refusal says code points, and its message states no figure**: the figures are in the
  error's `count` and `bound`, as data (`a_length_refusal_says_code_points_and_names_no_place`,
  `a_length_refusal_carries_the_count_and_the_bound`).
- **Every read agrees with a second reading** that knows no line of the library: the standard
  library's address readers, bounds of networks, round trips of Punycode and of names, and random
  octets that must never panic (`tests/second_reading.rs`).
- **The decoder of octets reads as `core::str` does**, an ill-formed subpart being one character of
  the code `0xD800 + its first octet`, of the size ltr8-unicode-units gives it (unit tests of
  `src/text.rs`, four, three against the standard library).
- **The library's IDNA property of every code point agrees with the hub's derivation** but on a
  code point assigned after the derivation's Unicode, 15.1 against the library's 18.0
  (`scripts/check-idna-table.py`, a step of CI).
- **No text costs more than the search finds**, and none holds memory beyond its stated bound
  (`examples/search.rs`, a step of CI).
- **Every public enum is `#[non_exhaustive]`**, held by a `compile_fail` doctest on each, beside a
  twin that compiles. `BuildError`'s field is private, held the same way.
- **Every setter, `build` and the builder of a format that holds no list are `const`**
  (`a_format_of_no_list_is_a_constant`, `a_format_of_no_list_is_made_in_a_static`), and a format
  is shared between threads unchanged (`a_format_is_shared_between_threads_and_does_not_change`).
- **Every public type is `Send`, `Sync`, `UnwindSafe` and `RefUnwindSafe`**
  (`the_types_are_send_sync_unwind_safe_and_debug`), every refusal is an error with no source
  (`every_error_is_an_error`) and a read gives the library's one error and does not wrap it
  (`a_read_gives_the_value_or_the_error_itself`).
- **The only dependencies are ltr8-unicode-units and ltr8-unicode-identifier, and what they
  bring** (`the_library_depends_on_the_ltr8_unicode_libraries_and_what_they_bring_alone`), and the
  library needs no standard library but `alloc`, which ltr8-unicode-units needs too
  (ltr8-io/ltr8-unicode-units#30): CI builds for `thumbv7m-none-eabi`.
