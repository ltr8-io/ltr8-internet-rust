//! A caller that binds a field's type to one read and one write of a configured format, as a
//! schema's serializer does: the facets of a type make one format, and each type the field may be
//! is bound to a read of the shape `(&str) -> Result<V, E>` and a write of the shape
//! `(&mut String, &V) -> Result<(), E>`, found by the type and by no name. A caller's own type is
//! bound through the value function and the write of parts. It uses the public surface alone.

use std::net::Ipv4Addr;

use ltr8_internet::{
    BuildError, EuiError, EuiFormat, EuiWidth, HostParts, HostPort, HostPortFormat,
    HostPortParserError, Ipv4AddressFormat, Ipv4Network, Ipv4NetworkFormat, Iri, IriFormat,
    IriParserError, NetworkParserError,
};

/// A caller's error, made at the call from the library's and the text the caller gave.
#[derive(Debug, PartialEq)]
struct FieldError<E> {
    text: Option<String>,
    error: E,
}

type Read<V, E> = Box<dyn Fn(&str) -> Result<V, FieldError<E>>>;
type Write<V, E> = Box<dyn Fn(&mut String, &V) -> Result<(), FieldError<E>>>;

struct Binding<V, E> {
    read: Read<V, E>,
    write: Write<V, E>,
}

/// The facets a schema gives a network's type.
#[derive(Clone)]
struct NetworkFacets {
    min_prefix: Option<u8>,
    within: Option<Vec<Ipv4Network>>,
}

impl NetworkFacets {
    fn format(&self) -> Result<Ipv4NetworkFormat, BuildError> {
        let mut builder = Ipv4NetworkFormat::builder();
        if let Some(least) = self.min_prefix {
            builder = builder.min_prefix(least);
        }
        if let Some(within) = &self.within {
            builder = builder.within(within);
        }
        builder.build()
    }
}

/// A caller's own network, of a mask and not of a length.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Masked {
    base: u32,
    mask: u32,
}

trait Bound: Sized + 'static {
    fn bind(format: Ipv4NetworkFormat) -> Binding<Self, NetworkParserError>;
}

impl Bound for Ipv4Network {
    fn bind(format: Ipv4NetworkFormat) -> Binding<Self, NetworkParserError> {
        let reader = format.clone();
        Binding {
            read: Box::new(move |text| {
                reader.read(text).map_err(|error| FieldError {
                    text: Some(text.to_owned()),
                    error,
                })
            }),
            write: Box::new(move |sink, network| {
                format
                    .write(sink, *network)
                    .map_err(|error| FieldError { text: None, error })
            }),
        }
    }
}

impl Bound for Masked {
    fn bind(format: Ipv4NetworkFormat) -> Binding<Self, NetworkParserError> {
        let reader = format.clone();
        Binding {
            read: Box::new(move |text| {
                reader
                    .read_value(text, |base, length| Masked {
                        base,
                        mask: u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0),
                    })
                    .map_err(|error| FieldError {
                        text: Some(text.to_owned()),
                        error,
                    })
            }),
            write: Box::new(move |sink, masked| {
                format
                    .write_parts(sink, masked.base, masked.mask.count_ones() as u8)
                    .map_err(|error| FieldError { text: None, error })
            }),
        }
    }
}

impl Bound for String {
    fn bind(format: Ipv4NetworkFormat) -> Binding<Self, NetworkParserError> {
        let reader = format.clone();
        Binding {
            read: Box::new(move |text| {
                reader
                    .read_str(text)
                    .map(str::to_owned)
                    .map_err(|error| FieldError {
                        text: Some(text.to_owned()),
                        error,
                    })
            }),
            write: Box::new(move |sink, text| {
                format
                    .write_str(sink, text)
                    .map_err(|error| FieldError { text: None, error })
            }),
        }
    }
}

fn round<V: Bound + PartialEq + std::fmt::Debug>(facets: &NetworkFacets, text: &str) -> String {
    let binding = V::bind(facets.format().unwrap());
    let value = (binding.read)(text).unwrap();
    let mut written = String::new();
    (binding.write)(&mut written, &value).unwrap();
    assert_eq!((binding.read)(&written).unwrap(), value);
    written
}

#[test]
fn each_type_of_a_field_is_bound_to_one_read_and_one_write() {
    let facets = NetworkFacets {
        min_prefix: Some(8),
        within: Some(vec!["10.0.0.0/8".parse().unwrap()]),
    };
    assert_eq!(round::<Ipv4Network>(&facets, "10.1.0.0/16"), "10.1.0.0/16");
    assert_eq!(round::<Masked>(&facets, "10.1.0.0/16"), "10.1.0.0/16");
    assert_eq!(round::<String>(&facets, "10.1.0.0/16"), "10.1.0.0/16");
    let text = String::bind(facets.format().unwrap());
    assert!((text.read)("010.1.0.0/16").is_err());
    assert!((text.write)(&mut String::new(), &"11.0.0.0/8".to_owned()).is_err());
}

#[test]
fn a_caller_makes_its_own_error_at_the_call() {
    let facets = NetworkFacets {
        min_prefix: Some(16),
        within: None,
    };
    let binding = Masked::bind(facets.format().unwrap());
    let refused = (binding.read)("10.0.0.0/8").unwrap_err();
    assert_eq!(refused.text.as_deref(), Some("10.0.0.0/8"));
    assert_eq!(
        format!("{:?}", refused.error),
        "Bound { constraint: MinPrefix, bound: 16 }"
    );
    let mut sink = String::new();
    let refused = (binding.write)(
        &mut sink,
        &Masked {
            base: 0x0A00_0000,
            mask: 0xFF00_0000,
        },
    )
    .unwrap_err();
    assert_eq!(refused.text, None);
    assert!(sink.is_empty());
    let refused = (binding.write)(
        &mut sink,
        &Masked {
            base: 0x0A01_0203,
            mask: 0xFFFF_0000,
        },
    )
    .unwrap_err();
    assert!(matches!(refused.error, NetworkParserError::HostBits { .. }));
    assert!(sink.is_empty());
}

/// An address and an EUI are bound the same way, the address to the host's type and the EUI to a
/// number or to octets, each by the read and the write that type has.
#[test]
fn an_address_and_an_eui_are_bound_by_their_types() {
    let format = Ipv4AddressFormat::STANDARD;
    let read: Read<Ipv4Addr, ltr8_internet::AddressParserError> = Box::new(move |text| {
        Ipv4AddressFormat::STANDARD
            .read(text)
            .map_err(|error| FieldError {
                text: Some(text.to_owned()),
                error,
            })
    });
    let write: Write<Ipv4Addr, ltr8_internet::AddressParserError> =
        Box::new(move |sink, address| {
            format
                .write(sink, *address)
                .map_err(|error| FieldError { text: None, error })
        });
    let address = read("192.0.2.1").unwrap();
    let mut text = String::new();
    write(&mut text, &address).unwrap();
    assert_eq!(text, "192.0.2.1");
    let eui = EuiFormat::new(EuiWidth::Eui64);
    let bytes: Read<Vec<u8>, EuiError> = Box::new(move |text| {
        eui.read(text).map_err(|error| FieldError {
            text: Some(text.to_owned()),
            error,
        })
    });
    let write_octets: Write<Vec<u8>, EuiError> = Box::new(move |sink, octets| {
        eui.write(sink, octets)
            .map_err(|error| FieldError { text: None, error })
    });
    let octets = bytes("02:00:5e:10:00:00:00:01").unwrap();
    let mut text = String::new();
    write_octets(&mut text, &octets).unwrap();
    assert_eq!(text, "02-00-5E-10-00-00-00-01");
    assert!(write_octets(&mut text, &octets[..6].to_vec()).is_err());
    assert_eq!(text, "02-00-5E-10-00-00-00-01");
}

/// A caller's own endpoint: a name or an address, as its own text, and a port.
#[derive(Debug, Clone, PartialEq)]
enum Endpoint {
    Name(String, u16),
    Address(u128, u16),
}

/// A host and port is bound to the library's type and to a caller's own, by the value function and
/// the write of parts; a reference to the library's type and to its text, under the facets of a
/// schema.
#[test]
fn a_host_and_port_and_a_reference_are_bound_by_their_types() {
    let format = HostPortFormat::builder()
        .allow_no_port(false)
        .min_port(1)
        .build()
        .unwrap();
    let read: Read<HostPort, HostPortParserError> = Box::new(move |text| {
        format.read(text).map_err(|error| FieldError {
            text: Some(text.to_owned()),
            error,
        })
    });
    let write: Write<HostPort, HostPortParserError> = Box::new(move |sink, host_port| {
        format
            .write(sink, host_port)
            .map_err(|error| FieldError { text: None, error })
    });
    let host_port = read("Example.COM:0443").unwrap();
    let mut text = String::new();
    write(&mut text, &host_port).unwrap();
    assert_eq!(text, "example.com:443");
    let refused = read("example.com").unwrap_err();
    assert_eq!(refused.text.as_deref(), Some("example.com"));
    let own: Read<Endpoint, HostPortParserError> = Box::new(move |text| {
        format
            .read_value(text, |host, port| {
                let port = port.unwrap_or_default();
                match host {
                    HostParts::Name { text, .. } => Endpoint::Name(text.to_owned(), port),
                    HostParts::Ipv4(bits) => Endpoint::Address(u128::from(bits), port),
                    HostParts::Ipv6(bits) => Endpoint::Address(bits, port),
                    _ => unreachable!("a host of a kind the test does not know"),
                }
            })
            .map_err(|error| FieldError {
                text: Some(text.to_owned()),
                error,
            })
    });
    let write_own: Write<Endpoint, HostPortParserError> = Box::new(move |sink, endpoint| {
        let (host, port) = match endpoint {
            Endpoint::Name(text, port) => (HostParts::Name { text, idn: false }, *port),
            Endpoint::Address(bits, port) => (HostParts::Ipv6(*bits), *port),
        };
        format
            .write_parts(sink, host, Some(port))
            .map_err(|error| FieldError { text: None, error })
    });
    assert_eq!(
        own("[::1]:80").unwrap(),
        Endpoint::Address(1, 80),
        "an IPv6 address"
    );
    let mut text = String::new();
    write_own(&mut text, &own("[::1]:080").unwrap()).unwrap();
    assert_eq!(text, "[::1]:80");
    let mut text = String::new();
    let refused = write_own(&mut text, &Endpoint::Name("a b".to_owned(), 80)).unwrap_err();
    assert!(matches!(refused.error, HostPortParserError::Syntax { .. }));
    assert!(text.is_empty());
    let refused = write_own(&mut text, &Endpoint::Name("a".to_owned(), 0)).unwrap_err();
    assert!(matches!(refused.error, HostPortParserError::Bound { .. }));
    // A reference of a schema's facets: its schemes and no fragment.
    let format = IriFormat::builder()
        .schemes(&["https"])
        .allow_fragment(false)
        .build()
        .unwrap();
    let reader = format.clone();
    let read: Read<Iri, IriParserError> = Box::new(move |text| {
        reader.read(text).map_err(|error| FieldError {
            text: Some(text.to_owned()),
            error,
        })
    });
    let write: Write<Iri, IriParserError> = Box::new(move |sink, iri| {
        format
            .write(sink, iri)
            .map_err(|error| FieldError { text: None, error })
    });
    let iri = read("https://example.com/a?b").unwrap();
    let mut text = String::new();
    write(&mut text, &iri).unwrap();
    assert_eq!(text, "https://example.com/a?b");
    assert!(read("http://example.com/").is_err());
    let other = IriFormat::STANDARD.read("https://example.com/#f").unwrap();
    let refused = write(&mut text, &other).unwrap_err();
    assert!(matches!(refused.error, IriParserError::Constraint { .. }));
    assert_eq!(text, "https://example.com/a?b");
}
