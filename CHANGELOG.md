# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## Unreleased

The address, network and EUI parsers are replaced by formats, each one value that reads a text and
writes a value under the same options (Refs ltr8-io/ltr8-io-standards#99). The host name, host,
host and port, mailbox, reference, template and Punycode reads are unchanged. Each break below is
against 1.0.0.

Removed:

- `parse_ipv4`, `parse_ipv6`, `is_ipv4` and `is_ipv6`.
- `Ipv4AddressParser`, `Ipv6AddressParser`, `Ipv4NetworkParser` and `Ipv6NetworkParser`, their
  builders, their `ANY`, `parse`, `is_valid` and `violation`.
- `parse_eui48`, `parse_eui64`, `is_eui48`, `is_eui64`, `eui48_text` and `eui64_text`.
- `NetworkConstraint::ZeroHostBits`, which is now the variant `NetworkParserError::HostBits`.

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
  make no error, and `is_valid` answers whether. An EUI is read as a `u64` by `read` and as octets
  by `read_bytes` and `try_read_bytes`. Each takes a `str` or octets, and a range is a slice.
- The writes `write`, of a value, `write_parts`, of its parts (`write_bytes` of an EUI's octets),
  and `write_str`, of a text as given, into a `String` or a `Vec<u8>`, with `is_writable`,
  `is_writable_parts` (`is_writable_bytes`) and `is_writable_str`. A write refuses what the
  format's read refuses, with the same error, and a refused write appends nothing. `Sink` is the
  sealed trait of the two sinks.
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
- `Ipv4Network::parse`, `Ipv6Network::parse`, `is_valid` and `FromStr` stay, and admit host bits
  as they did.
- The hub's suite is pinned at a1d0e1defc3df433776e1d97202ff85a6615c07b, whose cases are those of
  the commit before.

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
