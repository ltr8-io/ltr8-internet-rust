# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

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
