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
    println!("HostNameParser {}", size_of::<HostNameParser>());
    println!("HostPortParser {}", size_of::<HostPortParser>());
    println!("MailboxParser {}", size_of::<MailboxParser>());
    println!("IriParser {}", size_of::<IriParser>());
    println!("UriTemplateParser {}", size_of::<UriTemplateParser>());
    println!("Ipv4AddressFormat {}", size_of::<Ipv4AddressFormat>());
    println!("Ipv6NetworkFormat {}", size_of::<Ipv6NetworkFormat>());
    println!("EuiFormat {}", size_of::<EuiFormat>());
    println!("HostNameParserError {}", size_of::<HostNameParserError>());
    println!("IriParserError {}", size_of::<IriParserError>());
    println!("NetworkParserError {}", size_of::<NetworkParserError>());
}
