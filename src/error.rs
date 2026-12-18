//! The error type of the crate.

use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The operating system could not provide random bytes.
    Random,
    /// The message is shorter than [`OVERHEAD`](crate::OVERHEAD).
    TooShort,
    /// The message has an unknown format version.
    UnsupportedVersion,
    /// The tag does not match: wrong key, wrong associated data or a modified message.
    Authentication,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the operating system could not provide random bytes",
            Self::TooShort => "message is too short",
            Self::UnsupportedVersion => "unsupported message version",
            Self::Authentication => "authentication failed",
        })
    }
}

impl std::error::Error for Error {}
