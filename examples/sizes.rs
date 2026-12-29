//! The size of each value the library makes, as `size_of` says, which the README's table holds.
use core::mem::size_of;
use ltr8_internet::*;

fn main() {
    println!("HostName {}", size_of::<HostName>());
    println!("Host {}", size_of::<Host>());
    println!("HostPort {}", size_of::<HostPort>());
    println!("Mailbox {}", size_of::<Mailbox>());
    println!("Iri {}", size_of::<Iri>());
    println!("UriTemplate {}", size_of::<UriTemplate>());
    println!("Ipv4Network {}", size_of::<Ipv4Network>());
    println!("Ipv6Network {}", size_of::<Ipv6Network>());
    println!("HostNameFormat {}", size_of::<HostNameFormat>());
    println!("HostPortFormat {}", size_of::<HostPortFormat>());
    println!("MailboxFormat {}", size_of::<MailboxFormat>());
    println!("IriFormat {}", size_of::<IriFormat>());
    println!("UriTemplateFormat {}", size_of::<UriTemplateFormat>());
    println!("Ipv4AddressFormat {}", size_of::<Ipv4AddressFormat>());
    println!("Ipv6NetworkFormat {}", size_of::<Ipv6NetworkFormat>());
    println!("EuiFormat {}", size_of::<EuiFormat>());
    println!("HostNameParserError {}", size_of::<HostNameParserError>());
    println!("IriParserError {}", size_of::<IriParserError>());
    println!("NetworkParserError {}", size_of::<NetworkParserError>());
}
