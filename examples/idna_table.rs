//! Prints the IDNA property of every code point, one character each: `P` for PVALID, `J` for
//! CONTEXTJ, `O` for CONTEXTO, `D` for DISALLOWED and `U` for UNASSIGNED, in the order of the code
//! points from U+0000 to U+10FFFF with each surrogate as `D`. Then the version of Unicode.

use ltr8_internet::{IdnaProperty, idna_property, idna_unicode_version};

fn main() {
    let mut line = String::new();
    for point in 0..=0x10_FFFFu32 {
        line.push(match char::from_u32(point).map(idna_property) {
            Some(IdnaProperty::PValid) => 'P',
            Some(IdnaProperty::ContextJ) => 'J',
            Some(IdnaProperty::ContextO) => 'O',
            Some(IdnaProperty::Unassigned) => 'U',
            _ => 'D',
        });
    }
    println!("{line}");
    println!("{}", idna_unicode_version());
}
