# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## 1.1.0 - YYYY-MM-DD

Every parser is replaced by a format, one value that reads a text and writes a value under the
same options (Refs ltr8-io/ltr8-io-standards#99): of an address, a network and an EUI, and of a
host name, a host, a host and port, a mailbox, a reference and a URI Template. The Punycode reads
are unchanged. Each break below is against 1.0.0.

The tests read the hub's suite at version 3 of the case format, through the reader the Rust ports
share. The published crate is unchanged by it.

Removed:

- `parse_ipv4`, `parse_ipv6`, `is_ipv4` and `is_ipv6`.
- `Ipv4AddressParser`, `Ipv6AddressParser`, `Ipv4NetworkParser` and `Ipv6NetworkParser`, their
  builders, their `ANY`, `parse`, `is_valid` and `violation`.
- `parse_eui48`, `parse_eui64`, `is_eui48`, `is_eui64`, `eui48_text` and `eui64_text`.
- `NetworkConstraint::ZeroHostBits`, which is now the variant `NetworkParserError::HostBits`.
- `HostName::parse`, `HostName::is_valid`, `Host::parse`, `Host::is_valid`, `HostPort::parse`,
  `HostPort::is_valid`, `Mailbox::parse`, `Mailbox::is_valid`, `Iri::parse_uri`, `Iri::parse_iri`,
  `Iri::is_uri`, `Iri::is_iri`, `UriTemplate::parse` and `UriTemplate::is_valid`.
- `HostNameParser`, `HostPortParser`, `MailboxParser`, `IriParser` and `UriTemplateParser`, their
  builders, their `ANY`, `parse`, `is_valid` and `violation`, and `IriParser::URI`,
  `IriParser::IRI`, `uri_builder` and `iri_builder`.
- The options `allow_idn`, `allow_no_port`, `allow_relative` and `allow_fragment`, each true where
  unset, with no alias and nothing deprecated (Refs ltr8-io/ltr8-internet#80), and the constraints
  that were theirs: `HostNameConstraint`, whose one member was `AllowIdn`, and with it
  `HostNameParserError::Constraint`, so that a host name's error has `Syntax` alone;
  `HostPortConstraint::AllowIdn` and `HostPortConstraint::AllowNoPort`, and
  `HostPortParserError::Constraint`, the port's bounds being `Bound`; and
  `IriConstraint::AllowRelative` and `IriConstraint::AllowFragment`.

Added:

- `Ipv4AddressFormat` and `Ipv6AddressFormat`, of the options `within` and `excluding`;
  `Ipv4NetworkFormat` and `Ipv6NetworkFormat`, of `min_prefix`, `max_prefix`, `within` and
  `excluding`, which read and write a network with no host bit set; and `EuiFormat`, of `width`,
  an `EuiWidth` of `Eui48` (the default) or `Eui64`. Each has `STANDARD`, the format of no option,
  which is its `Default`, and `builder()`, whose `build()` answers a `BuildError` for options that
  admit nothing. `EuiFormat::new(width)` is `const`. The accessors answer the options in force,
  `min_prefix()` 0 and `max_prefix()` the width where unset, and a list as the format holds it; a
  format built again from them is equal.
- The reads `read`, of the value; `read_str`, the text as given and borrowed; and `read_value`,
  which hands the value's parts to a function: an address's bits, a network's bits and prefix
  length, and an EUI's number. `try_read`, `try_read_str` and `try_read_value` answer `None` and
  make no error, and `is_valid` answers whether. An EUI is read as its octets by `read` and as a
  `u64` by `read_u64` and `try_read_u64`. Each takes a `str` or octets, and a range is a slice.
- The writes `write`, of a value (an EUI's octets), `write_parts`, of its parts (an EUI's number),
  and `write_str`, of a text as given, into a `String` or a `Vec<u8>`, with `is_writable`,
  `is_writable_parts` and `is_writable_str`. A write refuses what the
  format's read refuses, with the same error, and a refused write appends nothing. `Sink` is the
  sealed trait of the two sinks.
- `HostNameFormat`, of `refuse_idn`; `HostFormat`, of no option, which has `STANDARD` and no
  builder; `HostPortFormat`, of `refuse_idn`, `refuse_no_port`, `min_port` and `max_port`;
  `MailboxFormat`, of `allow_dot_atom_domain`, `allow_internationalized`, `min_length` and
  `max_length`; `IriFormat`, of `grammar`, an `IriGrammar` of `Iri` (the default) or `Uri`,
  `min_length`, `max_length`, `refuse_relative`, `schemes` and `refuse_fragment`, with
  `IriFormat::new(grammar)`; and `UriTemplateFormat`, of `min_length`, `max_length` and
  `max_level`. Each has `STANDARD`, its `Default`, the reads, the writes and the accessors above;
  every one but `IriFormat`, which holds a list, is `Copy` and made in a `const`. The accessors
  answer the options in force: `min_port()` 0 and `max_port()` 65535 where unset, a length its
  default, a mailbox's `max_length()` 1,024 in every mode, and `refuse_idn()`, `refuse_no_port()`,
  `refuse_relative()` and `refuse_fragment()` false.
- The reasons of the four `refuse_` options (Refs ltr8-io/ltr8-internet#80):
  `HostNameReason::InternationalizedLabel`, with `HostReason::InternationalizedLabel`, which a
  `HostPortReason::Host` carries and `HostFormat` never gives; `HostPortReason::MissingPort`; and
  `IriReason::MissingScheme` and `IriReason::Fragment`. Each message names its option and holds
  nothing of the text.
- What a value function is handed: of a host name, its text and whether it holds an A-label or a
  U-label; of a host, `HostParts`, a name's text and that, or an IPv4 or IPv6 address's bits; of a
  host and port, those and the port; of a mailbox, its text and the place of its `@`; of a
  reference, its text and `IriParts`, the range of each part and the host's kind; and of a
  template, its text and its level. `write_parts` of `HostFormat` and of `HostPortFormat` takes
  `HostParts` back, judges a name's text as a host name and appends it as given. A mailbox, a
  reference and a template have no `write_parts`.
- A write's spelling: a host name in its U-label form, as `unicode()`; a host as `Display` writes
  it, an IPv6 address unbracketed; a host and port with an IPv6 address bracketed and the port in
  its fewest digits; and a mailbox, a reference and a template as their text. Every host is
  written: an `Ipv6Addr` holds no scope.
- `HostPortParserError::Bound { constraint, bound }`, `UriTemplateParserError::Bound { constraint,
  bound }`, and `Length { constraint, count, bound }` of `MailboxParserError`, `IriParserError` and
  `UriTemplateParserError`, whose `count` is the text's length in code points.
- `NetworkParserError::HostBits`, `NetworkParserError::Bound { constraint, bound }`, and
  `Unwritable { reason }` of `NetworkParserError` and `EuiError`, with `UnwritableReason`:
  `EuiWidth`, a number past the format's width or octets of another length, and `PrefixLength`, a
  prefix length past the address's width.

Changed:

- A network's `min_prefix` and `max_prefix` refusals are `NetworkParserError::Bound { constraint,
  bound }`, with the option's figure as data, and were `Constraint { constraint }`. A network with
  a host bit set is refused as `HostBits`, and was `Constraint { constraint: ZeroHostBits }`. The
  order of the judgements is the same: host bits, `min_prefix`, `max_prefix`, `within`,
  `excluding`. Every text is read as before.
- An EUI is a `u64` or octets of a `Vec<u8>`, and was a `[u8; 6]` or a `[u8; 8]`.
- A host and port's `min_port` and `max_port` refusals are `HostPortParserError::Bound {
  constraint, bound }`, with the option's figure, and were `Constraint { constraint }`. A
  template's `max_level` refusal is `UriTemplateParserError::Bound { constraint, bound }`, and was
  `Constraint { constraint, bound: None }`.
- A length refusal of a mailbox, a reference and a template is `Length { constraint, count,
  bound }`, with `bound` the figure in force and `count` the text's code points, and was
  `Constraint { constraint, bound: Some(bound) }`. The `Constraint` variant of `MailboxParserError`
  and of `UriTemplateParserError` is gone. `IriParserError::Constraint`, of `schemes` alone,
  carries `scheme_end`, where the scheme ends, in place of `bound`.
- **A break: the four options that narrow a read are `refuse_` options, false where unset, and
  refuse as syntax** (Refs ltr8-io/ltr8-internet#80). `refuse_idn` of a host name and of a host
  and port, `refuse_no_port` of a host and port, and `refuse_relative` and `refuse_fragment` of a
  reference take the place of `allow_idn`, `allow_no_port`, `allow_relative` and
  `allow_fragment`, with the sense inverted. Each builder method takes a `bool`, and the field is a
  plain `bool`, so a builder given `false` is one left unset. A text one refuses is a `Syntax`
  refusal with a reason and an index, in its place in the format's order, and was a `Constraint`
  of the option, with no index:

  | Option | Refused | Reason | Index |
  |---|---|---|---|
  | `refuse_idn` | a name with a label that begins `xn--` in any case, or holds a character beyond ASCII, an octet of no character among them | `INTERNATIONALIZED_LABEL`; of a host and port, `HOST` carrying it | the label's start |
  | `refuse_no_port` | no `:` after the host, or nothing after the `:` | `MISSING_PORT` | the text's length |
  | `refuse_relative` | a reference with no scheme | `MISSING_SCHEME` | 0 |
  | `refuse_fragment` | a reference with a `#` | `FRAGMENT` | the first `#` |

  So a text may be refused for another reason than it was: under `refuse_idn` a label beyond ASCII
  is refused before IDNA's rules judge it, and the labels after it are not read, so `BÜCHER.example`
  is `INTERNATIONALIZED_LABEL` at 0 and `bücher..a` is not `EMPTY_LABEL`; under `refuse_relative`
  `ht tp://x` is `MISSING_SCHEME` at 0, and not `COLON_IN_FIRST_SEGMENT`; a refusal of the four
  comes before `schemes`, `min_port` and `max_port`. A write is refused for the same reason, after
  the length and before the constraints, as the read of the text it would have appended, with the
  read's index into that text: `write` of a host name or of a host and port under `refuse_idn` at
  the first internationalized label's start in the name's U-labels, `write` and `write_parts` of a
  host and port under `refuse_no_port` at the text's length, so `example.com` with no port is
  `MISSING_PORT` at 11, and a reference's `write` at the index its read names, so `s:a#f` under
  `refuse_fragment` is `FRAGMENT` at 3. A host name is written as its U-labels, so one with an
  internationalized label is refused under `refuse_idn` whatever spelling it was read from. A caller
  moves `allow_x(false)` to `refuse_x(true)`, drops `allow_x(true)`, asks `refuse_x()` in place of
  `!allow_x()`, and matches `Syntax { reason, .. }` of the reason above in place of
  `Constraint { constraint: AllowX }`. A format built without the four answers every text and every
  value as before.
- `min_length` and `max_length` of a mailbox, a reference and a template take a `u64`, and took a
  `usize`.
- The reference format of no option reads an IRI. In 1.0.0 `IriParser::uri_builder()` read a URI
  and `iri_builder()` an IRI, and no builder was the default; a URI is now read by
  `IriFormat::new(IriGrammar::Uri)` or the builder's `grammar(IriGrammar::Uri)`.
- `HostName`, `Host`, `HostPort` and `Mailbox`'s `FromStr` read as `STANDARD` does, as they did.
  Every text is read as before, and refused for the same reason at the same index.
- `Ipv4Network::parse`, `Ipv6Network::parse`, `is_valid` and `FromStr` stay, and admit host bits
  as they did.
- The hub's suite is pinned at fca64b706fdaf8c5b3fdce305d3dceefcd1a6006, which states the four
  `refuse_` options (ltr8-io/ltr8-internet#94).

## 1.0.0 - 2026-12-17

The first release (ltr8-io/ltr8-internet#35). It reads the network identifiers of the hub's
contract: IPv4 and IPv6 addresses and CIDR networks, EUI-48 and EUI-64 addresses, host names by
IDNA2008, hosts and hosts with ports, mailboxes, URI and IRI references, URI Templates with their
expansion, and Punycode, each with the parser and the options the contract gives. It needs no
standard library, only `alloc`, and holds no `unsafe`.

- **Dependencies.** Two, of the family: ltr8-unicode-units, which counts a length and reads the
  maximal subparts of ill-formed UTF-8, and ltr8-unicode-identifier, by which a host name is
  judged.
- **Values.** An address is `core::net`'s `Ipv4Addr` or `Ipv6Addr`, and an EUI a `[u8; 6]` or a
  `[u8; 8]`. A network, a host name, a host, a host and port, a reference, a mailbox and a template
  are types of the library. A text is anything that gives bytes, a `str` or bytes that may be no
  UTF-8, and an index counts bytes.
- **Refusals.** Each family's error is its `...ParserError`, the `#[non_exhaustive]` enum of the
  kinds it refuses: `AddressParserError`, `NetworkParserError`, `HostNameParserError`,
  `HostPortParserError`, `IriParserError`, `MailboxParserError` and `UriTemplateParserError`, of
  `Syntax` and `Constraint`, and `PunycodeError`, of `Syntax` and `Limit`. A `match` on one keeps an
  arm for the rest, since a later minor version may add a kind. `EuiError` and `HostError` have one
  kind and no base.
- **What a refusal holds.** A refusal holds a reason, an index and an option, and no text, and a
  test holds that for every reference, template, mailbox, host name, host and Punycode refusal. A
  host and port's refusal of its host holds the host's reason as data, `HostPortReason::Host`.
- **Lengths.** A reference and a template are read to 8,192 code points, and a mailbox of dot atoms
  to 1,024, unless a parser sets `max_length`, to 65,536 and 8,192 at most. Each ill-formed subpart
  of UTF-8 counts one (Unicode section 3.9). The `Constraint` of a reference, a mailbox and a
  template carries `bound: Option<usize>`, the figure a text's length was held to for `min_length`
  and `max_length`, and `None` for every other option. A label's 63, a host name's 253 and a local
  part's 64 count octets, as their standards state them.
- **Punycode.** Punycode past 256 code points, read or written, is a limit that no option moves:
  `PunycodeError::Limit { limit, bound, index }`, of `PunycodeLimit::TooLong`, with the bound 256
  and the index 0 of a text read and none of a text written.
- **IDNA2008 over one label.** `idna_property` answers a code point's derived property,
  `idna_unicode_version` the Unicode version, 18.0, of ltr8-unicode-identifier's tables, which every
  compiler judges by. `idna_character_violation(label)` answers the place, in bytes, of the first
  character of a U-label that RFC 5892 does not permit where it stands; `idna_has_right_to_left`
  says whether RFC 5893's rule applies, and `idna_bidi_violation` answers the first of its six
  conditions that a label breaks, an `IdnaBidiRule` (ltr8-io/ltr8-internet#40).
