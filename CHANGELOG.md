# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## Unreleased

Refs ltr8-io/ltr8-internet#61.

- Changed: each family's error is its `ParserError`, the base of its kinds, and was its `Error`:
  `AddressParserError`, `NetworkParserError`, `HostNameParserError`, `HostPortParserError`,
  `IriParserError`, `MailboxParserError` and `UriTemplateParserError`. `EuiError` and `HostError`
  have one kind and keep their names.
- Added: the `Constraint` of an Iri, a mailbox and a URI Template carries `bound: Option<usize>`,
  the figure a text's length was held to for `min_length` and `max_length`, and `None` for every
  other option. The `Constraint` of an address, a network, a host name and a host and port, which
  have no length option, holds the option alone.
- Changed: Punycode's 256 code points, read and written, is a limit: `PunycodeError::Limit { limit,
  bound, index }`, of the new `PunycodeLimit::TooLong`, with the bound 256 and the index 0 of a text
  read and none of a text written. `PunycodeReason::TooLong` is removed.

- Added: the two questions of the hub's `docs/surface.md` about a label that were judged only inside
  the read of a host name. `idna_character_violation(label)` answers the place, in bytes, of the
  first character of a U-label that RFC 5892 does not permit where it stands, or `None`.
  `idna_has_right_to_left(label)` says whether the label holds a character of class `R`, `AL` or
  `AN`, which makes RFC 5893's rule apply to every label of its name, and
  `idna_bidi_violation(label)` answers the first of that rule's six conditions that the label
  breaks, an `IdnaBidiRule`, or `None`. A label is anything that gives bytes, and an octet that
  is no UTF-8 character is one that no label holds. Refs ltr8-io/ltr8-internet#40.

- Added: the first implementation, of the network identifiers of the hub's contract: IPv4 and IPv6
  addresses and CIDR networks, EUI-48 and EUI-64 addresses, host names by IDNA2008, hosts and hosts
  with ports, mailboxes, URI and IRI references, URI Templates with their expansion, and Punycode,
  each with the parser and the options the contract gives. A text is anything that gives bytes, and
  an index counts bytes. ltr8-io/ltr8-internet#35.
- Changed: a length is counted in code points, each ill-formed subpart of UTF-8 counting one
  (Unicode section 3.9), where it was counted in octets. This holds for `min_length` and
  `max_length` of a reference, a template and a mailbox, and for the 256 of Punycode. The defaults
  and the upper bounds are the same numbers, so a text of two-, three- or four-octet characters is
  admitted at up to four times as many octets as before. A label of 63, a host name of 253 and a
  local part of 64 stay octets. The messages say "code points" where they said "octets of UTF-8".
  ltr8-io/ltr8-internet#43.
- Changed: the crate depends on ltr8-unicode-units, which counts the length and reads the subparts
  of ill-formed UTF-8. The crate needs `alloc`, as it did, and so does ltr8-unicode-units
  (ltr8-io/ltr8-unicode-units#30). The crate's own count of a text is gone from `src/text.rs`:
  its decoder takes the size of an ill-formed subpart from the library.
  ltr8-io/ltr8-internet#43.
- Changed: a refusal holds nothing of the input. A refusal of this crate held a reason, an index
  and an option and no text before, and a test now holds that for every reference, template,
  mailbox, host name, host and Punycode refusal. ltr8-io/ltr8-internet#49.
