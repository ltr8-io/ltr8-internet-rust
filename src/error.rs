//! The refusals of every format, made by two macros so that each is the same shape: an enum of
//! reasons or of options, each variant with the stable name the hub's suite uses.

use core::error::Error;
use core::fmt;

/// Options that make no parser or format. Its message says which and why.
///
/// Its field is private, so that a program cannot make one, and a reason can be added:
///
/// ```compile_fail,E0423
/// let _ = ltr8_internet::BuildError("no reason");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BuildError(pub(crate) &'static str);

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for BuildError {}

/// An enum of names the suite states: `code()` is the name, `Display` a message that holds no
/// character of any text, and `ALL` lists the members. The enum is `#[non_exhaustive]`, which a
/// doctest holds, beside one that compiles.
macro_rules! code_enum {
    (
        $(#[$meta:meta])*
        $name:ident, $method:ident, $what:literal {
            $( $(#[$vmeta:meta])* $variant:ident = $code:literal => $message:literal ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[doc = ""]
        #[doc = "A minor version may add a member; a caller that matches every member keeps a"]
        #[doc = "default arm."]
        #[doc = ""]
        #[doc = "`#[non_exhaustive]`: a `match` outside the crate has an arm for the rest. Each of"]
        #[doc = "these compiles, and the second does not:"]
        #[doc = ""]
        #[doc = "```"]
        #[doc = concat!("use ltr8_internet::", stringify!($name), ";")]
        #[doc = concat!("fn f(x: ", stringify!($name), ") -> u8 {")]
        #[doc = "    match x {"]
        $( #[doc = concat!("        ", stringify!($name), "::", stringify!($variant), " => 0,")] )+
        #[doc = "        _ => 99,"]
        #[doc = "    }"]
        #[doc = "}"]
        #[doc = "```"]
        #[doc = ""]
        #[doc = "```compile_fail,E0004"]
        #[doc = concat!("use ltr8_internet::", stringify!($name), ";")]
        #[doc = concat!("fn f(x: ", stringify!($name), ") -> u8 {")]
        #[doc = "    match x {"]
        $( #[doc = concat!("        ", stringify!($name), "::", stringify!($variant), " => 0,")] )+
        #[doc = "    }"]
        #[doc = "}"]
        #[doc = "```"]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
        }

        impl $name {
            /// Every member, in the order of the enum.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            #[doc = concat!("The ", $what, "'s stable name.")]
            #[must_use]
            pub const fn $method(self) -> &'static str {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            const fn message(self) -> &'static str {
                match self {
                    $( Self::$variant => $message, )+
                }
            }
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(self.message())
            }
        }
    };
}

/// An error that is a refusal of a text or of a value by the options: its two variants, whose
/// fields are `#[non_exhaustive]` so that a member can be added, and which a program cannot make.
///
/// An error of a text's length carries the figure in `bound`. One that has no length option names
/// itself `option_only;` first, and holds the option alone.
macro_rules! refusal_error {
    (
        @make [$($extra:tt)*]
        $(#[$meta:meta])*
        $name:ident, $reason:ident, $constraint:ident, $index:ty, $syntax:literal, $constraint_text:literal
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            #[doc = $syntax]
            #[non_exhaustive]
            Syntax {
                /// What is wrong.
                reason: $reason,
                /// Where, in bytes from the start of what was read, which stands before a
                /// character.
                index: $index,
            },
            #[doc = $constraint_text]
            #[non_exhaustive]
            Constraint {
                /// The option that is broken.
                constraint: $constraint,
                $($extra)*
            },
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self {
                    Self::Syntax { reason, index } => {
                        write!(f, "{reason}")?;
                        $crate::error::at(f, *index)
                    }
                    Self::Constraint { constraint, .. } => {
                        // A length is said in code points, which is what the options count. The
                        // figure is not in the message: `bound` holds it, as data.
                        match constraint.name() {
                            "min_length" => f.write_str(
                                "fewer code points than the min_length option admits",
                            ),
                            "max_length" => f.write_str(
                                "more code points than the max_length option admits",
                            ),
                            name => write!(f, "the {name} option refuses it"),
                        }
                    }
                }
            }
        }

        impl Error for $name {}
    };
    (
        option_only;
        $($rest:tt)*
    ) => {
        $crate::error::refusal_error! { @make [] $($rest)* }
    };
    (
        $($rest:tt)*
    ) => {
        $crate::error::refusal_error! {
            @make
            [
                /// The figure the text's length was held to, in code points, for `min_length` and
                /// `max_length`; `None` for every other option. It is the option's figure, and
                /// nothing of the text.
                bound: Option<usize>,
            ]
            $($rest)*
        }
    };
}

/// A place in a message: `, at byte 5`, for an index that is a number or that may be none.
pub(crate) trait Place {
    fn place(&self) -> Option<usize>;
}

impl Place for usize {
    fn place(&self) -> Option<usize> {
        Some(*self)
    }
}

impl Place for Option<usize> {
    fn place(&self) -> Option<usize> {
        *self
    }
}

pub(crate) fn at(f: &mut fmt::Formatter<'_>, index: impl Place) -> fmt::Result {
    match index.place() {
        Some(index) => write!(f, ", at byte {index}"),
        None => Ok(()),
    }
}

/// A refused text's length in code points, each ill-formed subpart of UTF-8 one, as a `Length`
/// error carries it: counted only where that error is made.
pub(crate) fn count_of(text: &[u8]) -> u64 {
    u64::try_from(ltr8_unicode_units::code_point_length(text)).unwrap_or(u64::MAX)
}

/// A length refusal's message: it says code points, and states no figure, which the error holds as
/// data.
pub(crate) fn length_message(f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
    f.write_str(if name == "min_length" {
        "fewer code points than the min_length option admits"
    } else {
        "more code points than the max_length option admits"
    })
}

pub(crate) use code_enum;
pub(crate) use refusal_error;

code_enum! {
    /// Why a write refuses a value that its format has no text for, which no read gives. It says
    /// what is wrong with the value, and holds nothing of it: one fault has one reason in every
    /// format that can meet it.
    ///
    /// Two of the project's reasons have no member here, since no Rust value can hold them: an
    /// IPv6 address with a scope, which `Ipv6Addr` does not hold, and a port outside 0 to 65,535,
    /// which a `u16` does not.
    UnwritableReason, code, "reason" {
        /// An EUI of another width than the format's: an EUI-48 with a bit set above the 48th, or
        /// octets that are not six, or eight for an EUI-64.
        EuiWidth = "EUI_WIDTH" => "an EUI of another width than the format's",
        /// A prefix length above the width of the address: 32, or 128 for IPv6.
        PrefixLength = "PREFIX_LENGTH" => "a prefix length above the width of the address",
    }
}
