//! Master key generation and subkey derivation.

use blake3::Hasher;
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, random};

/// Length of the master key in bytes.
pub const KEY_LEN: usize = 32;

const ENCRYPTION_CONTEXT: &str = "blake3-cipher 2026-12-17 format v1 encryption key";
const AUTHENTICATION_CONTEXT: &str = "blake3-cipher 2026-12-17 format v1 authentication key";

/// Generates a random master key.
///
/// # Errors
/// Returns [`Error::Random`] if the operating system cannot provide random bytes.
pub fn generate_key() -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    random::fill(key.as_mut())?;
    Ok(key)
}

/// The two independent keys derived from a master key, wiped on drop.
pub(crate) struct Subkeys {
    pub(crate) encryption: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) authentication: Zeroizing<[u8; KEY_LEN]>,
}

impl Subkeys {
    pub(crate) fn derive(master: &[u8; KEY_LEN]) -> Self {
        Self {
            encryption: derive(ENCRYPTION_CONTEXT, master),
            authentication: derive(AUTHENTICATION_CONTEXT, master),
        }
    }
}

fn derive(context: &str, master: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut hasher = Zeroizing::new(Hasher::new_derive_key(context));
    hasher.update(master);
    let mut hash = hasher.finalize();
    let subkey = Zeroizing::new(*hash.as_bytes());
    hash.zeroize();
    subkey
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_keys_differ() {
        assert_ne!(*generate_key().unwrap(), *generate_key().unwrap());
    }

    #[test]
    fn subkeys_are_separated() {
        let master = [7; KEY_LEN];
        let subkeys = Subkeys::derive(&master);
        assert_ne!(*subkeys.encryption, *subkeys.authentication);
        assert_ne!(*subkeys.encryption, master);
        assert_ne!(*subkeys.authentication, master);
    }
}
