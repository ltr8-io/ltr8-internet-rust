//! Network identifiers, each read strictly by its RFC: URI and IRI references, IPv4 and IPv6
//! addresses, CIDR networks, EUI-48 and EUI-64 addresses, host names by IDNA2008, hosts, hosts and
//! ports, and mailboxes, with URI Templates and Punycode.
//!
//! A text is anything that gives its bytes, a `str` or octets that may be no UTF-8, and an index
//! counts bytes. Every read judges every octet itself and refuses with a reason and an index, or
//! with the option that a format's options break. A format writes too: into a
//! [`String`](alloc::string::String) or a [`Vec<u8>`](alloc::vec::Vec), what its read would read,
//! and refuses what its read refuses. Punycode is read and written by two functions.
//!
//! The crate is `#![no_std]` and needs `alloc`, as ltr8-unicode-units does, which counts a text's
//! length in code points. A host name is judged by ltr8-unicode-identifier's tables of Unicode, and
//! the crate carries none of its own.
//!
//! ```
//! use ltr8_internet::{HostNameFormat, Ipv6AddressFormat};
//!
//! let address = Ipv6AddressFormat::STANDARD.read("2001:DB8::1")?;
//! assert_eq!(address.to_string(), "2001:db8::1");
//! let name = HostNameFormat::STANDARD.read("B\u{fc}cher.example")?;
//! assert_eq!(name.ascii(), "xn--bcher-kva.example");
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
mod sink;
mod template;
mod text;

pub use address::{
    AddressConstraint, AddressParserError, AddressReason, Ipv4AddressFormat,
    Ipv4AddressFormatBuilder, Ipv6AddressFormat, Ipv6AddressFormatBuilder,
};
pub use error::{BuildError, UnwritableReason};
pub use eui::{EuiError, EuiFormat, EuiFormatBuilder, EuiReason, EuiWidth};
pub use host::{Host, HostError, HostFormat, HostParts, HostReason};
pub use host_name::{
    HostName, HostNameConstraint, HostNameFormat, HostNameFormatBuilder, HostNameParserError,
    HostNameReason,
};
pub use host_port::{
    HostPort, HostPortConstraint, HostPortFormat, HostPortFormatBuilder, HostPortParserError,
    HostPortReason,
};
pub use idna::{
    IdnaBidiRule, IdnaProperty, idna_bidi_violation, idna_character_violation,
    idna_has_right_to_left, idna_property, idna_unicode_version,
};
pub use iri::{
    HostKind, Iri, IriConstraint, IriFormat, IriFormatBuilder, IriGrammar, IriParserError,
    IriParts, IriReason,
};
pub use mailbox::{
    Mailbox, MailboxConstraint, MailboxFormat, MailboxFormatBuilder, MailboxParserError,
    MailboxReason,
};
pub use network::{
    Ipv4Network, Ipv4NetworkFormat, Ipv4NetworkFormatBuilder, Ipv6Network, Ipv6NetworkFormat,
    Ipv6NetworkFormatBuilder, NetworkConstraint, NetworkParserError, NetworkReason,
    PrefixLengthError,
};
pub use punycode::{
    PunycodeError, PunycodeLimit, PunycodeReason, decode_punycode, encode_punycode,
};
pub use sink::Sink;
pub use template::{
    ExpansionError, ExpansionReason, UriTemplate, UriTemplateConstraint, UriTemplateFormat,
    UriTemplateFormatBuilder, UriTemplateParserError, UriTemplateReason, Value, Variables,
};

/// Runs the examples of the README as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
