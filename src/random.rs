//! The single source of randomness.

use crate::Error;

/// Fills `buffer` with random bytes from the operating system.
pub(crate) fn fill(buffer: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buffer).map_err(|_| Error::Random)
}
