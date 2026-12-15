# Changelog

What each version of `ltr8-internet` changed. The versions are the project's, the same in every
port.

## Unreleased

- Added: the first implementation, of the network identifiers of the hub's contract: IPv4 and IPv6
  addresses and CIDR networks, EUI-48 and EUI-64 addresses, host names by IDNA2008, hosts and hosts
  with ports, mailboxes, URI and IRI references, URI Templates with their expansion, and Punycode,
  each with the parser and the options the contract gives. A text is anything that gives bytes, and
  an index counts bytes. ltr8-io/ltr8-internet#35.
