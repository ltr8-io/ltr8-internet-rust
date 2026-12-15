//! Searches for the dearest text of each format. It makes texts of many shapes at a size, reads
//! each, and measures the time of the read and the greatest memory that it holds at once. It
//! prints a table, and fails where a text it tried is dearer than the one named dearest for its
//! format, or where a read holds more memory than a multiple of the text that is stated here, or
//! where the cost of an octet at the greatest size is more than a few times what it is at the
//! least. Run it in release mode: `cargo run --release --example search`.
//!
//! The memory is exact, as it is counted by an allocator of this program's own. The time is the
//! least of several runs, and the comparison allows for the noise of a machine that is shared.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::OnceLock;
use std::time::Instant;

use ltr8_internet::{
    HostName, HostPort, IriParser, Mailbox, MailboxParser, UriTemplate, UriTemplateParser,
    decode_punycode,
};

thread_local! {
    /// The bytes held now and the most that were held, of this thread.
    static HELD: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

struct Counting;

fn grow(by: usize) {
    let _ = HELD.try_with(|held| {
        let (now, most) = held.get();
        held.set((now + by, most.max(now + by)));
    });
}

fn shrink(by: usize) {
    let _ = HELD.try_with(|held| {
        let (now, most) = held.get();
        held.set((now.saturating_sub(by), most));
    });
}

// SAFETY: every call is the system allocator's, and the count is of a `Cell` of the thread.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grow(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        shrink(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > layout.size() {
            grow(new_size - layout.size());
        } else {
            shrink(layout.size() - new_size);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most bytes that a call holds at once, beyond what was held before it.
fn peak<T>(call: impl FnOnce() -> T) -> (T, usize) {
    HELD.with(|held| {
        let (now, _) = held.get();
        held.set((now, now));
    });
    let before = HELD.with(Cell::get).0;
    let answer = call();
    let most = HELD.with(Cell::get).1;
    (answer, most - before)
}

/// Whether a read gave a value, which the compiler is made to keep so that its memory is made.
fn keep<T, E>(read: Result<T, E>) -> bool {
    let read = black_box(read);
    read.is_ok()
}

trait Pipe: Sized {
    fn pipe<T>(self, call: impl FnOnce(Self) -> T) -> T {
        call(self)
    }
}

impl<T> Pipe for T {}

type Make = fn(usize) -> String;
type Read = fn(&str) -> bool;

struct Shape {
    name: &'static str,
    make: Make,
}

struct Format {
    name: &'static str,
    read: Read,
    /// The sizes in octets: the default length, and the upper bound, or the sizes tried where a
    /// format has no length option.
    sizes: [usize; 2],
    /// The dearest shape, which nothing tried may be dearer than.
    dearest: &'static str,
    /// The most memory that a read holds, as a multiple of the text's octets, with a constant.
    memory: (usize, usize),
    shapes: Vec<Shape>,
}

/// A text of `unit` repeated to fill `n` octets and no more, and `end` after it, where it goes.
fn fill(unit: &str, n: usize, head: &str, tail: &str) -> String {
    let room = n.saturating_sub(head.len() + tail.len());
    let mut text = String::with_capacity(n);
    text.push_str(head);
    while text.len() - head.len() + unit.len() <= room {
        text.push_str(unit);
    }
    text.push_str(tail);
    text
}

/// A label of `length` characters from `first` on, each a different one, spread so that the code
/// points that are inserted are far apart, as `step` apart.
fn spread(first: u32, count: u32, step: u32, length: usize, k: usize) -> String {
    (0..length)
        .map(|i| {
            char::from_u32(first + ((i as u32 * step + k as u32 * 31) % count))
                .expect("a character")
        })
        .collect()
}

fn cjk(length: usize) -> impl Fn(usize) -> String {
    move |k| spread(0x4E00, 20_000, 7919, length, k)
}

fn arabic(length: usize) -> impl Fn(usize) -> String {
    move |k| spread(0x627, 20, 7, length, k)
}

fn latin(length: usize) -> impl Fn(usize) -> String {
    move |k| spread(0xE0, 30, 7, length, k)
}

/// The labels, joined by dots, that fill a text of `n` octets where it is no more than 300, to
/// A-labels of 253 octets, and otherwise to `n` octets, which the name is refused for after every
/// label is read.
fn names(n: usize, label: impl Fn(usize) -> String, tail: &str) -> String {
    let mut text = String::new();
    let (mut k, mut ascii) = (0, 0);
    loop {
        let next = label(k);
        let wide = HostName::parse(&next).map_or(64, |name| name.ascii().len());
        let over = if n <= 300 {
            ascii + wide + 1 > 253
        } else {
            text.len() + next.len() + 1 + tail.len() > n
        };
        if over {
            break;
        }
        if !text.is_empty() {
            text.push('.');
        }
        text.push_str(&next);
        ascii += wide + 1;
        k += 1;
    }
    text.push_str(tail);
    text
}

fn formats() -> Vec<Format> {
    vec![
        Format {
            name: "host name",
            read: |t| keep(HostName::parse(t)),
            // A name has no length option: a text of 253 octets and one of 1 MiB, which is
            // refused for its length after every label is read.
            sizes: [253, 1 << 20],
            dearest: "55 u with a diaeresis a label",
            memory: (0, 4096),
            shapes: vec![
                Shape {
                    name: "one-letter labels",
                    make: |n| fill("a.", n, "", "a"),
                },
                Shape {
                    name: "63-letter labels",
                    make: |n| fill(&format!("{}.", "a".repeat(63)), n, "", "a"),
                },
                Shape {
                    name: "10 CJK a label",
                    make: |n| names(n, cjk(10), ""),
                },
                Shape {
                    name: "15 CJK a label",
                    make: |n| names(n, cjk(15), ""),
                },
                Shape {
                    name: "18 CJK a label",
                    make: |n| names(n, cjk(18), ""),
                },
                Shape {
                    name: "15 CJK a label and a fault at the end",
                    make: |n| names(n, cjk(15), ".-"),
                },
                Shape {
                    name: "40 Latin-1 a label",
                    make: |n| names(n, latin(40), ""),
                },
                Shape {
                    name: "20 Latin-1 a label",
                    make: |n| names(n, latin(20), ""),
                },
                Shape {
                    name: "right to left, 25 a label",
                    make: |n| names(n, arabic(25), ""),
                },
                Shape {
                    name: "right to left, 15 a label",
                    make: |n| names(n, arabic(15), ""),
                },
                Shape {
                    name: "55 u with a diaeresis a label",
                    make: |n| names(n, |_| "\u{fc}".repeat(55), ""),
                },
                Shape {
                    name: "right to left, 50 the same letter a label",
                    make: |n| names(n, |_| "\u{5d0}".repeat(50), ""),
                },
                Shape {
                    name: "right to left, 40 in order a label",
                    make: |n| {
                        names(
                            n,
                            |k| {
                                (0..40)
                                    .map(|i| char::from_u32(0x5D0 + ((i + k) % 27) as u32).unwrap())
                                    .collect()
                            },
                            "",
                        )
                    },
                },
                Shape {
                    name: "A-labels of 15 CJK",
                    make: |n| {
                        names(
                            n,
                            |k| {
                                format!(
                                    "xn--{}",
                                    ltr8_internet::encode_punycode(&cjk(15)(k)).unwrap()
                                )
                            },
                            "",
                        )
                    },
                },
            ],
        },
        Format {
            name: "host and port",
            read: |t| keep(HostPort::parse(t)),
            sizes: [253 + 6, 1 << 20],
            dearest: "a name of 15 CJK a label, and a port of zeros",
            memory: (0, 4096),
            shapes: vec![
                Shape {
                    name: "a port of zeros",
                    make: |n| fill("0", n, "a:", ""),
                },
                Shape {
                    name: "a name of 15 CJK a label, and a port of zeros",
                    make: |n| {
                        let name = names(253.min(n), cjk(15), "");
                        let zeros = n.saturating_sub(name.len() + 1);
                        format!("{name}:{}", "0".repeat(zeros))
                    },
                },
            ],
        },
        Format {
            name: "reference (IRI)",
            read: |t| {
                static P: OnceLock<IriParser> = OnceLock::new();
                P.get_or_init(|| {
                    IriParser::iri_builder()
                        .max_length(1 << 16)
                        .build()
                        .unwrap()
                })
                .parse(t)
                .pipe(keep)
            },
            sizes: [8192, 65536],
            dearest: "queries and fragments",
            memory: (1, 64),
            shapes: vec![
                Shape {
                    name: "letters in the path",
                    make: |n| fill("a", n, "s:/", ""),
                },
                Shape {
                    name: "percent-encoded octets",
                    make: |n| fill("%41", n, "s:/", ""),
                },
                Shape {
                    name: "characters beyond ASCII in the path",
                    make: |n| fill("\u{1f600}", n, "s:/", ""),
                },
                Shape {
                    name: "an IPv6 literal and a port of digits",
                    make: |n| fill("0", n, "s://[::1]:", ""),
                },
                Shape {
                    name: "a fault at the last octet",
                    make: |n| fill("a", n - 1, "s:/", " "),
                },
                Shape {
                    name: "queries and fragments",
                    make: |n| fill("?", n, "s:/", ""),
                },
            ],
        },
        Format {
            name: "URI Template",
            read: |t| {
                static P: OnceLock<UriTemplateParser> = OnceLock::new();
                P.get_or_init(|| {
                    UriTemplateParser::builder()
                        .max_length(1 << 16)
                        .build()
                        .unwrap()
                })
                .parse(t)
                .pipe(keep)
            },
            sizes: [8192, 65536],
            dearest: "names of one letter in descending order",
            memory: (6, 64),
            shapes: vec![
                Shape {
                    name: "literals",
                    make: |n| fill("a", n, "", ""),
                },
                Shape {
                    name: "expressions of one name",
                    make: |n| fill("{a}", n, "", ""),
                },
                Shape {
                    name: "names of one letter in descending order",
                    make: |n| {
                        let mut text = String::from("{");
                        let mut k = 0usize;
                        while text.len() + 3 < n {
                            text.push(char::from(b'z' - (k % 26) as u8));
                            text.push(',');
                            k += 1;
                        }
                        text.push('a');
                        text.push('}');
                        text
                    },
                },
                Shape {
                    name: "the same name over and over",
                    make: |n| fill("a,", n, "{", "a}"),
                },
                Shape {
                    name: "long names that differ at the last letter",
                    make: |n| {
                        let long = "a".repeat(60);
                        let mut text = String::from("{");
                        let mut k = 0u32;
                        while text.len() + 63 < n {
                            text.push_str(&long);
                            text.push_str(&format!("{k:03}")[..2]);
                            text.push(',');
                            k += 1;
                        }
                        text.push_str("a}");
                        text
                    },
                },
            ],
        },
        Format {
            name: "mailbox",
            read: |t| {
                static P: OnceLock<MailboxParser> = OnceLock::new();
                P.get_or_init(|| {
                    MailboxParser::builder()
                        .allow_dot_atom_domain(true)
                        .max_length(8192)
                        .build()
                        .unwrap()
                })
                .parse(t)
                .pipe(keep)
            },
            sizes: [1024, 8192],
            dearest: "atoms of one letter",
            memory: (1, 64),
            shapes: vec![
                Shape {
                    name: "atoms of one letter",
                    make: |n| fill("a.", n, "", "a@a"),
                },
                Shape {
                    name: "one atom",
                    make: |n| fill("a", n, "", "@a"),
                },
                Shape {
                    name: "a fault at the last octet",
                    make: |n| fill("a", n - 1, "a@", "@"),
                },
            ],
        },
        Format {
            name: "Punycode",
            read: |t| keep(decode_punycode(t)),
            sizes: [256, 256],
            dearest: "digits that insert at the front",
            memory: (4, 64),
            shapes: vec![
                Shape {
                    name: "digits",
                    make: |n| fill("9", n, "", ""),
                },
                Shape {
                    name: "ASCII and a delimiter",
                    make: |n| fill("a", n, "", "-"),
                },
                Shape {
                    name: "digits that insert at the front",
                    make: |n| fill("ba", n, "", ""),
                },
            ],
        },
    ]
}

fn main() {
    let mut failed = false;
    let mut tolerance = 1.5f64;
    if let Some(value) = std::env::args().nth(1) {
        tolerance = value.parse().expect("a tolerance");
    }
    println!(
        "{:<18} {:<62} {:>9} {:>10} {:>10} {:>8}",
        "format", "shape", "octets", "ns/octet", "peak", "x text"
    );
    for format in formats() {
        let mut per_octet = [Vec::new(), Vec::new()];
        for (at, &size) in format.sizes.iter().enumerate() {
            if at == 1 && format.sizes[1] == format.sizes[0] {
                continue;
            }
            for shape in &format.shapes {
                let text = (shape.make)(size);
                let runs = (4_000_000 / text.len().max(1)).clamp(3, 2000);
                // A read of the text, once, for the memory, and then the least of several for time.
                let (answer, held) = peak(|| (format.read)(black_box(&text)));
                let mut best = u128::MAX;
                for _ in 0..7 {
                    let start = Instant::now();
                    for _ in 0..runs {
                        black_box((format.read)(black_box(&text)));
                    }
                    best = best.min(start.elapsed().as_nanos() / runs as u128);
                }
                let nanos = best as f64 / text.len() as f64;
                let times = held as f64 / text.len() as f64;
                println!(
                    "{:<18} {:<62} {:>9} {:>10.2} {:>10} {:>8.2}  {}",
                    format.name,
                    shape.name,
                    text.len(),
                    nanos,
                    held,
                    times,
                    if answer { "read" } else { "refused" }
                );
                per_octet[at].push((shape.name, nanos));
                // The memory is of one read, without the value kept: a text is held in one copy.
                let (factor, constant) = format.memory;
                if held > factor * text.len() + constant {
                    println!(
                        "FAIL: {} holds {held} octets of memory, more than {factor} x {} + {constant}",
                        shape.name,
                        text.len()
                    );
                    failed = true;
                }
            }
            let (named, named_cost) = per_octet[at]
                .iter()
                .copied()
                .find(|(name, _)| *name == format.dearest)
                .expect("the dearest shape is one of those tried");
            for &(name, cost) in &per_octet[at] {
                if cost > named_cost * tolerance {
                    println!(
                        "FAIL: {name} costs {cost:.2} ns an octet, more than {tolerance} x the {named_cost:.2} of {named}, which is named the dearest"
                    );
                    failed = true;
                }
            }
        }
        if format.sizes[0] != format.sizes[1] {
            let dearest = |at: usize| per_octet[at].iter().map(|&(_, c)| c).fold(0.0, f64::max);
            let (small, large) = (dearest(0), dearest(1));
            println!(
                "{:<18} dearest an octet: {small:.2} ns at {} octets, {large:.2} ns at {}",
                format.name, format.sizes[0], format.sizes[1]
            );
            if large > small * 4.0 + 5.0 {
                println!(
                    "FAIL: the cost of an octet grows past 4 times from {} to {}",
                    format.sizes[0], format.sizes[1]
                );
                failed = true;
            }
        }
    }
    // Mailbox and template and host name are asked of through a parser built once above; so are
    // the others. `Mailbox` is read here so that the type is used by its own name too.
    let _ = (Mailbox::is_valid("a@b"), UriTemplate::is_valid("a"));
    if failed {
        std::process::exit(1);
    }
}
