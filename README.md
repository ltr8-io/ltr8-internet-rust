# ltr8-internet-rust

`ltr8-internet` is a Rust library that reads the identifiers of a network, each by the standard that
defines it, strictly, and refuses a text with a reason and a place:

- URI and IRI references: RFC 3986 and RFC 3987, with their schemes, hosts, ports and parts;
- URI Templates: RFC 6570, read and expanded;
- IPv4 and IPv6 addresses and CIDR networks: RFC 3986, RFC 4291 and RFC 4632;
- EUI-48 and EUI-64 addresses: RFC 9542;
- host names, by IDNA2008: RFC 5890 to RFC 5893 and RFC 3492, judged by
  [ltr8-unicode-identifier](https://github.com/ltr8-io/ltr8-unicode-identifier-rust), a host that
  is a name, an IPv4 or an IPv6 address, and a host with a port;
- mailboxes: RFC 5321, RFC 5322 and RFC 6531;
- Punycode, which it reads and writes.

It uses `core::net` for an address, needs no standard library, uses no `unsafe`, and has two
dependencies, both of the ltr8 family: ltr8-unicode-units and ltr8-unicode-identifier. It is the
Rust port of the ltr8-internet project, one library in several languages, whose hub is
[ltr8-io/ltr8-internet](https://github.com/ltr8-io/ltr8-internet). This port's page is
https://ltr8.io/internet/rust, and the documentation of the ltr8 libraries is published at
https://ltr8.io.

## Install

```sh
cargo add ltr8-internet
```

Or in `Cargo.toml`:

```toml
[dependencies]
ltr8-internet = "1.1"
```

## Use

```rust
use ltr8_internet::{
    EuiFormat, HostNameFormat, HostPortFormat, Ipv4Network, Ipv4NetworkFormat, Ipv6AddressFormat,
    IriFormat, UriTemplateFormat, Value,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An address is the standard library's, read and written by a format in one spelling.
    let address = Ipv6AddressFormat::STANDARD.read("2001:DB8:0:0::1")?;
    let mut text = String::new();
    Ipv6AddressFormat::STANDARD.write(&mut text, address)?;
    assert_eq!(text, "2001:db8::1");

    // An EUI is its octets, or their number, written in upper case with hyphens.
    let eui = EuiFormat::STANDARD.read("00:00:5e:00:53:01")?;
    assert_eq!(eui, [0, 0, 0x5E, 0, 0x53, 1]);
    let mut text = String::new();
    EuiFormat::STANDARD.write(&mut text, &eui)?;
    assert_eq!(text, "00-00-5E-00-53-01");
    assert_eq!(EuiFormat::STANDARD.read_u64("00-00-5E-00-53-01")?, 0x5E00_5301);

    // A host name is read by IDNA2008, and holds the A-label and the U-label of its text.
    let name = HostNameFormat::STANDARD.read("B\u{fc}cher.example")?;
    assert_eq!(name.ascii(), "xn--bcher-kva.example");
    assert_eq!(name.unicode(), "b\u{fc}cher.example");
    assert!(name.is_internationalized());

    // A host and port is written in its one spelling: the name's U-labels, the port's fewest
    // digits.
    let host_port = HostPortFormat::STANDARD.read("XN--BCHER-KVA.example:080")?;
    let mut text = String::new();
    HostPortFormat::STANDARD.write(&mut text, &host_port)?;
    assert_eq!(text, "b\u{fc}cher.example:80");

    // A reference is read to its parts, as an IRI or, by its grammar, as a URI.
    let iri = IriFormat::STANDARD.read("http://[::1]:8080/a%20b?q#f")?;
    assert_eq!((iri.scheme(), iri.host(), iri.port()), (Some("http"), Some("::1"), Some("8080")));
    assert_eq!((iri.path(), iri.query(), iri.fragment()), ("/a%20b", Some("q"), Some("f")));

    // A text that is refused is refused with a reason and a byte index, never with a part of it.
    let refused = Ipv6AddressFormat::STANDARD.read("1::2::3").unwrap_err();
    assert_eq!(refused.to_string(), "a second double colon, at byte 5");

    // A format limits what it reads and what it writes: networks of /16 or longer, with no host
    // bit, within the one given.
    let format = Ipv4NetworkFormat::builder()
        .min_prefix(16)
        .within(&[Ipv4Network::parse("10.0.0.0/8")?])
        .build()?;
    assert!(format.is_valid("10.1.0.0/16"));
    assert!(!format.is_valid("10.0.0.0/8"));
    assert!(!format.is_valid("11.0.0.0/16"));
    assert!(!format.is_valid("10.1.0.1/16"));
    assert!(!format.is_writable(Ipv4Network::parse("10.1.0.1/16")?));

    // A template is read, and expanded over the values a function gives.
    let template = UriTemplateFormat::STANDARD.read("/users/{id}{?fields*}")?;
    assert_eq!(template.level(), 4);
    let expanded = template.expand(|name| match name {
        "id" => Some(Value::String("42".into())),
        "fields" => Some(Value::List(vec!["a".into(), "b".into()])),
        _ => None,
    })?;
    assert_eq!(expanded, "/users/42?fields=a&fields=b");
    Ok(())
}
```

## The public surface

| Item | What it is |
|---|---|
| `Ipv4AddressFormat`, `Ipv6AddressFormat` and builders | Read and write an `Ipv4Addr` or `Ipv6Addr`, or its bits; options `within` and `excluding`, lists of networks |
| `Ipv4Network`, `Ipv6Network` | An address and a prefix length; its host bits are kept as written, and its own `parse` admits them |
| `Ipv4NetworkFormat`, `Ipv6NetworkFormat` and builders | Read and write a network with no host bit set, or its bits and length; options `min_prefix`, `max_prefix`, `within`, `excluding` |
| `EuiFormat`, `EuiFormatBuilder`, `EuiWidth` | Read and write an EUI-48 or an EUI-64, as octets or, by `read_u64` and `write_parts`, as a `u64`; option `width` |
| `Sink` | Where a format writes: a `String` or a `Vec<u8>` |
| `HostName`, `HostNameFormat` and builder | A name with its `ascii()` and `unicode()` forms, written as its U-labels; option `refuse_idn` |
| `Host`, `HostFormat`, `HostParts` | A name or an address, read and written by the one format, which has no option; its parts, as a value function is handed them |
| `HostPort`, `HostPortFormat` and builder | A host with an optional port; options `refuse_idn`, `refuse_no_port`, `min_port`, `max_port` |
| `Mailbox`, `MailboxFormat` and builder | A local part and a domain, written as read; options `allow_dot_atom_domain`, `allow_internationalized`, `min_length`, `max_length` |
| `Iri`, `IriFormat` and builder, `IriGrammar`, `IriParts` | A URI or IRI reference, written as read; options `grammar`, `min_length`, `max_length`, `refuse_relative`, `schemes`, `refuse_fragment`; where its parts stand |
| `UriTemplate`, `UriTemplateFormat` and builder, `Value`, `Variables` | A template, its variables and `expand`, written as read; options `min_length`, `max_length`, `max_level` |
| `decode_punycode`, `encode_punycode` | RFC 3492 |
| `idna_property`, `IdnaProperty`, `idna_unicode_version` | A code point's IDNA2008 property, and the Unicode version it comes from |
| `idna_character_violation`, `idna_has_right_to_left`, `idna_bidi_violation`, `IdnaBidiRule` | The place, in bytes, of the first character of a label that RFC 5892 does not permit; whether RFC 5893's Bidi rule applies to it; and the first of its six conditions that it breaks |
| `BuildError` | Options that make no format |
| the `*Error`, `*Reason`, `*Constraint` types | A refusal: `Syntax { reason, index }`, of the grammar and of the four `refuse_` options, `Constraint { constraint }`, a length's `Length { constraint, count, bound }` of a reference, a mailbox and a URI Template, a bound's `Bound { constraint, bound }` of a network, a host and port and a template; of a network, `HostBits`; of a reference's option, `Constraint { constraint, scheme_end }`; of Punycode, `Limit { limit, bound, index }`; of a write, `Unwritable { reason }` |
| `UnwritableReason` | Why a value is not written: an EUI wider than the format's, or a prefix length wider than the address |

A text is anything that gives its bytes (`T: AsRef<[u8]> + ?Sized`), and an index counts bytes from
the start of the text given. A range of a larger text is read as a slice of it, and an index of its
read counts from the slice's start. An index that is `None` means the reason names no place, as
`NAME_TOO_LONG`. The text may be no UTF-8: an octet that is none is refused where it stands, as any
other character that the text may not hold there is. Every reason has a stable `code()` and a
`name()`, and every public enum is `#[non_exhaustive]`. A minor version may add a reason or a
constraint; a caller that matches every one keeps a default arm. The formats of a family of options
are values: those made of the same options once resolved are equal, and a setter at its default is
the same as one left out.

Four options narrow what the grammar reads, each false where unset: `refuse_idn` of a host name and
of a host and port, `refuse_no_port` of a host and port, and `refuse_relative` and
`refuse_fragment` of a reference. They break no constraint: a text one refuses is a `Syntax`
refusal with a reason and an index, in its place in the format's order. `refuse_idn` refuses a
label that begins `xn--`, in any case, or holds a character beyond ASCII, as
`INTERNATIONALIZED_LABEL` at the label's start, before IDNA's rules judge it, and a host and port
carries it as `HOST`; `refuse_no_port` refuses no port, or an empty one, as `MISSING_PORT` at the
text's length; `refuse_relative` a reference with no scheme as `MISSING_SCHEME` at 0, and
`refuse_fragment` one with a fragment as `FRAGMENT` at the first `#`. Each comes after the length
and before every other option.

A format reads a text and writes a value under the same options. `read` answers the value,
`read_str` the text as given, borrowed, and `read_value` hands the value's parts to a function;
`try_read`, `try_read_str` and `try_read_value` answer `None` and make no error, and `is_valid`
answers whether. `write` appends the value's text to a `String` or a `Vec<u8>`, `write_parts`
appends the text of its parts and `write_str` a text as given, each refusing what the format's read
refuses, with the same error, and writing nothing then. A write of a value or of parts is refused as
the read of the text it would have appended, with the read's reason and its index into that text:
under `refuse_idn` the first internationalized label's start in a name's U-labels, and under
`refuse_no_port` the text's length, so a host and port of `example.com` and no port is
`MISSING_PORT` at 11. `is_writable`, `is_writable_parts` and `is_writable_str` answer whether. A
caller's own error is made with `map_err`.

Each write chooses one spelling. An address, a network and an EUI are spelled as above. A host
name is its U-label form in lower case, a host the same or an address unbracketed, and a host and
port the host with an IPv6 address bracketed, then `:` and the port in its fewest digits. A
mailbox, a reference and a template are their text as read: their write is of that text, held to
the format's options, so a value read under wider options may be refused. A name's A-label form,
a bracketed host and a port's leading zeros are written as a text, by `write_str`. A value function
is handed, of a host name, its text and whether it holds an A-label or a U-label; of a host,
`HostParts`, a name's text and that, or an address's bits; of a host and port, those and the port;
of a mailbox, its text and the place of its `@`; of a reference, its text and `IriParts`, where each
part stands; and of a template, its text and level. `write_parts` of a host and of a host and port
takes `HostParts` back, and appends a name's text as given, as `write_str` does, where `write`
appends its U-label form. A mailbox, a reference and a template have no `write_parts`: their parts
are their text.

## From 1.0

Every read is a call on a format, which writes too. Punycode's two functions are as they were.

| 1.0 | Now |
|---|---|
| `parse_ipv4(text)`, `parse_ipv6(text)` | `Ipv4AddressFormat::STANDARD.read(text)`, `Ipv6AddressFormat::STANDARD.read(text)` |
| `is_ipv4(text)`, `is_ipv6(text)` | `Ipv4AddressFormat::STANDARD.is_valid(text)`, `Ipv6AddressFormat::STANDARD.is_valid(text)` |
| `Ipv4AddressParser`, `Ipv6AddressParser` and their builders | `Ipv4AddressFormat`, `Ipv6AddressFormat` and their builders |
| `Ipv4NetworkParser`, `Ipv6NetworkParser` and their builders | `Ipv4NetworkFormat`, `Ipv6NetworkFormat` and their builders |
| `ANY` of an address or network parser | `STANDARD`, which is also `Default` |
| `parser.parse(text)`, `parser.is_valid(text)` | `format.read(text)`, `format.is_valid(text)` |
| `parser.violation(&value)` | `format.is_writable(value)`, and the error of `format.write` |
| `NetworkParserError::Constraint { constraint: ZeroHostBits }` | `NetworkParserError::HostBits` |
| `NetworkParserError::Constraint { constraint: MinPrefix }`, `MaxPrefix` | `NetworkParserError::Bound { constraint, bound }`, with the option's figure |
| `NetworkConstraint::ZeroHostBits` | gone: `HostBits` is its variant |
| `parse_eui48(text)`, `parse_eui64(text)` of `[u8; 6]`, `[u8; 8]` | `EuiFormat::STANDARD.read(text)`, `EuiFormat::new(EuiWidth::Eui64).read(text)` of a `Vec<u8>`, or `read_u64` of a `u64` |
| `is_eui48(text)`, `is_eui64(text)` | `EuiFormat::STANDARD.is_valid(text)`, `EuiFormat::new(EuiWidth::Eui64).is_valid(text)` |
| `eui48_text(&octets)`, `eui64_text(&octets)` | `format.write(&mut text, &octets)`, or `format.write_parts(&mut text, number)` |
| `Ipv4Network::parse`, `is_valid` and `FromStr`, which admit host bits | the same |
| `HostName::parse(text)`, `HostName::is_valid(text)` | `HostNameFormat::STANDARD.read(text)`, `HostNameFormat::STANDARD.is_valid(text)` |
| `HostNameParser` and its builder, `ANY`, `parse`, `is_valid` | `HostNameFormat` and its builder, `STANDARD`, `read`, `is_valid` |
| `Host::parse(text)`, `Host::is_valid(text)` | `HostFormat::STANDARD.read(text)`, `HostFormat::STANDARD.is_valid(text)` |
| `HostPort::parse(text)`, `HostPort::is_valid(text)` | `HostPortFormat::STANDARD.read(text)`, `HostPortFormat::STANDARD.is_valid(text)` |
| `HostPortParser` and its builder, `ANY`, `parse`, `is_valid` | `HostPortFormat` and its builder, `STANDARD`, `read`, `is_valid` |
| `HostPortParserError::Constraint { constraint: MinPort }`, `MaxPort` | `HostPortParserError::Bound { constraint, bound }`, with the option's figure |
| `allow_idn(false)` of a host name or a host and port, `allow_no_port(false)`, `allow_relative(false)`, `allow_fragment(false)` | `refuse_idn(true)`, `refuse_no_port(true)`, `refuse_relative(true)`, `refuse_fragment(true)`; `allow_x(true)` is the default, and goes |
| `allow_idn()`, `allow_no_port()`, `allow_relative()`, `allow_fragment()` | `!refuse_idn()`, `!refuse_no_port()`, `!refuse_relative()`, `!refuse_fragment()` |
| `HostNameParserError::Constraint { constraint: AllowIdn }`, and `HostNameConstraint` | `HostNameParserError::Syntax { reason: HostNameReason::InternationalizedLabel, index }`, at the label's start; `HostNameConstraint` is gone |
| `HostPortParserError::Constraint { constraint: AllowIdn }` | `HostPortParserError::Syntax { reason: HostPortReason::Host(HostReason::InternationalizedLabel), index }`, at the label's start |
| `HostPortParserError::Constraint { constraint: AllowNoPort }` | `HostPortParserError::Syntax { reason: HostPortReason::MissingPort, index }`, at the text's length |
| `IriParserError::Constraint { constraint: AllowRelative, .. }` | `IriParserError::Syntax { reason: IriReason::MissingScheme, index: 0 }` |
| `IriParserError::Constraint { constraint: AllowFragment, .. }` | `IriParserError::Syntax { reason: IriReason::Fragment, index }`, at the first `#` |
| `Mailbox::parse(text)`, `Mailbox::is_valid(text)` | `MailboxFormat::STANDARD.read(text)`, `MailboxFormat::STANDARD.is_valid(text)` |
| `MailboxParser` and its builder, `ANY`, `parse`, `is_valid` | `MailboxFormat` and its builder, `STANDARD`, `read`, `is_valid`; `min_length` and `max_length` take a `u64` |
| `MailboxParserError::Constraint { constraint, bound }` | `MailboxParserError::Length { constraint, count, bound }`, with the text's count of code points |
| `Iri::parse_uri(text)`, `Iri::is_uri(text)` | `IriFormat::new(IriGrammar::Uri).read(text)`, `.is_valid(text)` |
| `Iri::parse_iri(text)`, `Iri::is_iri(text)` | `IriFormat::STANDARD.read(text)`, `IriFormat::STANDARD.is_valid(text)` |
| `IriParser::URI`, `IriParser::IRI` | `IriFormat::new(IriGrammar::Uri)`, `IriFormat::STANDARD` |
| `IriParser::uri_builder()`, `IriParser::iri_builder()` | `IriFormat::builder().grammar(IriGrammar::Uri)`, `IriFormat::builder()` |
| `IriParserError::Constraint { constraint: MinLength, bound }`, `MaxLength` | `IriParserError::Length { constraint, count, bound }` |
| `IriParserError::Constraint { constraint, bound: None }` | `IriParserError::Constraint { constraint, scheme_end }`, where the scheme ends |
| `UriTemplate::parse(text)`, `UriTemplate::is_valid(text)` | `UriTemplateFormat::STANDARD.read(text)`, `UriTemplateFormat::STANDARD.is_valid(text)` |
| `UriTemplateParser` and its builder, `ANY`, `parse`, `is_valid` | `UriTemplateFormat` and its builder, `STANDARD`, `read`, `is_valid`; `min_length` and `max_length` take a `u64` |
| `UriTemplateParserError::Constraint { constraint: MinLength, bound }`, `MaxLength` | `UriTemplateParserError::Length { constraint, count, bound }` |
| `UriTemplateParserError::Constraint { constraint: MaxLevel, .. }` | `UriTemplateParserError::Bound { constraint, bound }`, with the option's figure |
| `parser.violation(&value)` of a name, a host and port, a reference or a template | `format.is_writable(&value)`, and the error of `format.write` |
| `HostName`, `Host`, `HostPort` and `Mailbox`'s `FromStr` | the same, as `STANDARD`'s read |

## What was read

The library was written from the hub's contract, at commit
`6fc2193ce659efd3212f7f44c288e628ce1139a9`, and its conformance suite of 8,597 cases. The
standards were not read in full by the author of this port: what the library claims of RFC 3986,
RFC 3987, RFC 6570, RFC 4291, RFC 4632, RFC 9542, RFC 5321, RFC 5322, RFC 6531, RFC 3492 and
RFC 5890 to RFC 5893 is what the hub's contract states of them and what the suite holds, and the
errata were not read. A reading of the standards is left to the reviewer, and to the hub.

## Lengths

The limits are the library's, and not the standards': the standards bound a label, a host name,
and a mailbox's local part and domain, but no reference, template or whole mailbox. A type that
has an option for it has a default maximum, which a caller can raise to eight times it and no
further. A length is code points of the text as it is written, each ill-formed subpart of UTF-8
counting one (Unicode section 3.9), and is judged before the text is parsed, `min_length` first. A
text is read no further than its limit allows, which ltr8-unicode-units decides.

| Type | Default | Upper bound |
|---|---|---|
| Reference (`IriFormat`) | 8,192 | 65,536 |
| URI Template (`UriTemplateFormat`) | 8,192 | 65,536 |
| Mailbox, with `allow_dot_atom_domain` | 1,024 | 8,192 |

- **A text past a length option** is refused as a length, `Length { constraint: MaxLength, count,
  bound }` (or `MinLength`), with no index, and the message says code points: "more code points
  than the max_length option admits". The `bound` is the figure the length was held to, in code
  points, `min_length` or `max_length` (the default where it is not set): it is the option's
  figure, and nothing of the text. The `count` is the text's length in code points, which `read`
  counts once it refuses; `try_read` and `is_valid` make no error and count no further than the
  bound. A text that is malformed is a `Syntax` refusal with a reason and an index, so the two are
  told apart by the variant.
- **The mailbox row** applies only with `allow_dot_atom_domain`. Without it the standards bound the
  local part (64 octets, RFC 5321) and the domain (253 octets as A-labels), which keep every mailbox
  within 318 code points, and a builder given `min_length` or `max_length` makes no format:
  `build()` gives a `BuildError`. `max_length()` answers 1,024 in every mode.
- **A host name and Punycode have no length option**, so the eight-times rule does not apply and
  their length is not judged before the text is read. A host name is bounded by the standard's own
  limits, 63 octets a label and 253 octets a name, as A-labels, and a longer text is refused as a
  label or a name after its labels are read (`LABEL_TOO_LONG`, `NAME_TOO_LONG`), so a text of
  1 MiB costs as much an octet as a short one (see the costs). Punycode is held to 256 code points,
  which is the library's limit and not RFC 3492's, and a longer text is refused as
  `PunycodeError::Limit { limit: PunycodeLimit::TooLong, bound: 256, index }` before the text is
  decoded: the index is 0 of a text read, and none of a text written.
- **Every family's error is its `...ParserError`**, the enum of the kinds it refuses (`Syntax`,
  `Constraint`, `Length` of a reference, a mailbox and a template, `Bound` of a network, a host and
  port and a template, for a network `HostBits`, for Punycode `Limit`, and for a format's write
  `Unwritable`), and `#[non_exhaustive]`: a later version may add a kind, so a `match` on it keeps
  an arm for the rest. `HostError` and `HostNameParserError` have one kind, `Syntax`, and
  `EuiError` two, `Syntax` and `Unwritable`.
- **A host and port** is bounded by its host, as a host name is. A port's digits are not bounded,
  and leading zeros are read as the number: `a:00000001` is port 1, and so is the same with a
  million zeros.
- **A writer is not limited.** `expand` builds the text its values make: a template of 18 KB, with
  lists of values, was expanded to 240 MB. A caller that expands a template over values it does not
  trust holds the sizes of the values itself.
- **A text past the upper bound** is not read: it takes a parser of one's own.

To raise a default:

```rust
use ltr8_internet::{IriConstraint, IriFormat, IriParserError};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = format!("http://example.com/{}", "a".repeat(10_000));
    // The default of 8,192 code points refuses it, for its length.
    assert!(matches!(
        IriFormat::STANDARD.read(&text),
        Err(IriParserError::Length {
            constraint: IriConstraint::MaxLength,
            count: 10_019,
            bound: 8192,
            ..
        })
    ));
    // A format raised to 16,384 code points reads it. The most that can be asked is 65,536.
    let format = IriFormat::builder().max_length(16_384).build()?;
    assert!(format.is_valid(&text));
    assert!(IriFormat::builder().max_length(65_537).build().is_err());
    Ok(())
}
```

## What the suite runs

9,493 cases in 41 files: 9,345 run, of which 8,097 pass and 1,248 are asked nothing by a stated
cause, and 148 are skipped for a capability the port lacks.
A Rust `str` holds no lone surrogate, so the 123 cases of `lone_surrogates` are skipped, the 5 of
`NOT_UNICODE` among them, and so are the 25 of `other_family_network`, whose `within` or
`excluding` names a network of the other family, which an option of an `Ipv4Network` or an
`Ipv6Network` does not hold. 20 cases state an option that no Rust type holds (a figure below 0,
or above the `u8` or `u16` it is): no program can give such a format, so the run asks nothing of
them and counts them as held by no format. The cases of `octets` run, since a read takes bytes.

The value of a mailbox, a reference and a template is its text: the run reads each case's text by
the widest format of its type, whose every option admits what it can, and writes the value under
the case's options, which must append the text or refuse it as the read does. 1,228 of those
texts are refused by the widest format, and so by every format of the type, and give no value to
write. The value's own writer, `to_string`, is held to no option, and is asked of no text that the
case's format refuses. A network's text is the write that the value cases of `cidr4` and `cidr6`
state, and each is asked.

The suite is read at version 3 of the case format by the reader the Rust ports share,
`tests/reader/`, at the hub's commit that `scripts/fetch-references.sh` pins. It asks each case of
every read, quiet read, check and write the adapter, `tests/hub/adapter.rs`, states, and holds the
figures of the run to `tests/hub/counts.rs`. The tests of this port's own that state cases of the
suite again, by their names, stay beside it: `a_write_judges_the_options_in_the_order_of_the_read`,
`a_network_of_an_option_is_read_to_its_last_bit`,
`a_write_of_a_host_and_port_judges_the_options_in_the_order_of_the_read` and
`a_length_refusal_carries_the_count_and_the_bound` (`tests/format.rs`), and
`the_cases_the_hub_added_to_names_and_punycode_are_answered` (`tests/limits.rs`).

## How much it costs

Measured with `examples/search.rs`, in release mode, on an Apple M-series laptop, over
texts of each shape the search tries, at the default length and at its upper bound; time is for
the whole read divided by the text's octets, memory is the peak of bytes held while the read runs,
by a counting allocator, divided by the text's octets. `cargo run --release --example search`
asserts what it prints, and asserts that nothing it tries is dearer than the shape it names.

| Type | Dearest text | Octets | ns an octet | Memory, times the text |
|---|---|---|---|---|
| Host name | 55 `u` with a diaeresis in a label, 253 octets as A-labels | 443 | 41 to 48 | 1.6 |
| Host name | the same, 1 MiB, refused for its length | 1,048,505 | 40 to 47 | 0 |
| Host and port | a name of 15 CJK in a label, and a port | 259 | 20 to 21 | 1.5 |
| Reference | queries and fragments | 8,192 / 65,536 | 2.8 to 3.1 | 1.0 |
| URI Template | names of one letter in descending order | 8,192 / 65,536 | 22 to 25 | 5.0 |
| Mailbox | atoms of one letter | 1,024 / 8,192 | 2.3 to 3.1 | 1.0 |
| Punycode | digits that insert at the front | 256 | 10 to 12 | 2.0 |

A host name is judged label by label and refused for its length only when its last label is
read, so a text of 1 MiB costs as much an octet as one of 443 and holds no memory while it is read:
the cost is linear in the text. A template's cost is where its names are ordered once, to find the
first use of each: it is the same an octet at 8,192 octets as at 65,536, and its memory, while it
is read, is the place of each name, 4 bytes, and their order, 2 bytes, which is 5 times a text of
names of one letter, and none of it is kept.

**Kept memory.** A value keeps no more than its size. A host name is one allocation of the A-label
and the U-label forms, and a template, a reference and a mailbox are the text and, for a template,
four bytes for the place of each of its names. A test counts every allocation and its bytes
(`tests/allocations.rs`): a read of a host name is one, a template `{a}{b}{a}` is four and the two
that are kept hold 9 and 8 bytes.

A refusal and a check take nothing from the heap, and a read only what it keeps, for a name each of
whose labels NFC's quick check settles, as Yes or as No: every label of ASCII that is no A-label,
every label none of whose characters the quick check leaves open, and an A-label whose Punycode
decodes to such a label. This holds for every call that judges a text as a host name: those of a
host name, a host and a host and port, and those of a mailbox whose domain is internationalized
(`a_run_of_combining_marks_is_the_one_allocation_of_a_check`, over 300,000 generated names, 117,140
of them settled). A label that the quick check leaves open may take the heap in those calls, since
the NFC check of the released ltr8-unicode-identifier, which this library calls, keeps four
characters on the stack: U+1F82, U+1F82 and U+1161 take it, and U+1F82 and U+1161 do not; `x`, four
U+0301 and `y` take it, and `x`, three U+0301 and `y` do not. The exact condition is that crate's,
and is not promised. It goes when that crate's check stops taking the heap.

**Size.** `size_of`, from `examples/sizes.rs`: `HostName` 24 bytes, `Mailbox` 24, `UriTemplate`
40, `Iri` 96, `Host` 32, `HostPort` 40, `Ipv4Network` 5, `Ipv6Network` 17. The compiled code,
summed over the sections of each release `rlib` for `thumbv7m-none-eabi` with
`scripts/section-sums.py` (text, read-only data, data and bss; debug sections left out), is
109,941 bytes for this crate, of which the reads that are generic over `T` are counted where a
program uses them and not here, and 360,272 for ltr8-unicode-identifier, whose tables are 276,232
of them, and 155,892 for `unicode-normalization`.

## Requirements

Rust 1.85 or later, edition 2024. The crate is `#![no_std]` and needs `alloc`: it builds for a
target that has `alloc` and no `std`, and ltr8-unicode-units, which it depends on, needs `alloc`
too (ltr8-io/ltr8-unicode-units#30). Its dependencies are ltr8-unicode-units, which brings nothing,
and ltr8-unicode-identifier, and what that brings: `unicode-normalization`, `tinyvec` and
`tinyvec_macros`. A test checks that nothing else is there.

## Building

```sh
./scripts/fetch-references.sh    # the conformance suite the tests read, from the hub
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked    # the target hub runs all or none: filter one, as cargo test --lib <filter>
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo build --locked --target thumbv7m-none-eabi
./scripts/test-lowest.sh    # the tests, on the oldest dependencies that Cargo.toml admits
```

## Issues and contributions

Every port of the project answers the same questions. The ports agree on `MAJOR.MINOR`, and the
patch is each port's own, so every port at `1.0.x` gives the answers of the suite at `1.0`, but for
the [differences the hub
lists](https://github.com/ltr8-io/ltr8-internet/blob/main/docs/differences.md).

A problem with this library, or with the project, is reported at the hub's
[issues](https://github.com/ltr8-io/ltr8-internet/issues), whichever port it concerns. Pull
requests are not accepted here: the ports must answer alike, so a change is made by the project
across every port at once, from an issue at the hub. The hub's
[CONTRIBUTING.md](https://github.com/ltr8-io/ltr8-internet/blob/main/CONTRIBUTING.md) gives the
policy in full.

## Licence

Copyright (c) 2026, [Litterat Pty Ltd](https://litterat.io).

Apache License 2.0; see
[LICENSE](https://github.com/ltr8-io/ltr8-internet-rust/blob/main/LICENSE).
