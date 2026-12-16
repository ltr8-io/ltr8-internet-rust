//! Network identifiers, each read strictly by its RFC: URI and IRI references, IPv4 and IPv6
//! addresses, CIDR networks, EUI-48 and EUI-64 addresses, host names by IDNA2008, hosts, hosts and
//! ports, and mailboxes, with URI Templates and Punycode.
//!
//! A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an index
//! counts bytes. Every read judges every octet itself and refuses with a reason and an index, or
//! with the option that a parser's options break.
//!
//! The crate is `#![no_std]` and needs `alloc`, as ltr8-unicode-units does, which counts a text's
//! length in code points. A host name is judged by ltr8-unicode-identifier's tables of Unicode, and
//! the crate carries none of its own.
//!
//! ```
//! use ltr8_internet::{HostName, parse_ipv6};
//!
//! assert_eq!(parse_ipv6("2001:DB8::1")?.to_string(), "2001:db8::1");
//! assert_eq!(HostName::parse("B\u{fc}cher.example")?.ascii(), "xn--bcher-kva.example");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
// The doctests and the unit tests use what the standard library has.
#[cfg(any(test, doctest))]
extern crate std;

mod address;
mod error;
mod eui;
mod host;
mod host_name;
mod host_port;
mod idna;
mod iri;
mod mailbox;
mod network;
mod punycode;
mod template;
mod text;

pub use address::{
    AddressConstraint, AddressParserError, AddressReason, Ipv4AddressParser,
    Ipv4AddressParserBuilder, Ipv6AddressParser, Ipv6AddressParserBuilder, is_ipv4, is_ipv6,
    parse_ipv4, parse_ipv6,
};
pub use error::BuildError;
pub use eui::{
    EuiError, EuiReason, eui48_text, eui64_text, is_eui48, is_eui64, parse_eui48, parse_eui64,
};
pub use host::{Host, HostError, HostReason};
pub use host_name::{
    HostName, HostNameConstraint, HostNameParser, HostNameParserBuilder, HostNameParserError,
    HostNameReason,
};
pub use host_port::{
    HostPort, HostPortConstraint, HostPortParser, HostPortParserBuilder, HostPortParserError,
    HostPortReason,
};
pub use idna::{
    IdnaBidiRule, IdnaProperty, idna_bidi_violation, idna_character_violation,
    idna_has_right_to_left, idna_property, idna_unicode_version,
};
pub use iri::{
    HostKind, Iri, IriConstraint, IriParser, IriParserBuilder, IriParserError, IriReason,
};
pub use mailbox::{
    Mailbox, MailboxConstraint, MailboxParser, MailboxParserBuilder, MailboxParserError,
    MailboxReason,
};
pub use network::{
    Ipv4Network, Ipv4NetworkParser, Ipv4NetworkParserBuilder, Ipv6Network, Ipv6NetworkParser,
    Ipv6NetworkParserBuilder, NetworkConstraint, NetworkParserError, NetworkReason,
    PrefixLengthError,
};
pub use punycode::{
    PunycodeError, PunycodeLimit, PunycodeReason, decode_punycode, encode_punycode,
};
pub use template::{
    ExpansionError, ExpansionReason, UriTemplate, UriTemplateConstraint, UriTemplateParser,
    UriTemplateParserBuilder, UriTemplateParserError, UriTemplateReason, Value, Variables,
};

/// Runs the examples of the README as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
