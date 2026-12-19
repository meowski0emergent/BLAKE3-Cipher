//! Master key generation and subkey derivation.

use std::sync::OnceLock;

use blake3::Hasher;
use blake3::hazmat::{ContextKey, HasherExt, hash_derive_key_context};
use zeroize::Zeroizing;

use crate::{Error, random};

/// Length of the master key in bytes.
pub const KEY_LEN: usize = 32;

const CONTEXT: &str = "blake3-cipher 2026-12-19 format v2 subkeys";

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
    /// Both keys are the two halves of one 64-byte `derive_key` output, so this costs a single
    /// compression for the master key.
    pub(crate) fn derive(master: &[u8; KEY_LEN]) -> Self {
        // The context key depends only on the constant context string, so hash that once.
        static CONTEXT_KEY: OnceLock<ContextKey> = OnceLock::new();
        let context_key = CONTEXT_KEY.get_or_init(|| hash_derive_key_context(CONTEXT));

        let mut hasher = Zeroizing::new(Hasher::new_from_context_key(context_key));
        hasher.update(master);
        let mut output = Zeroizing::new(hasher.finalize_xof());
        let mut keys = Zeroizing::new([0u8; 2 * KEY_LEN]);
        output.fill(keys.as_mut());

        let mut subkeys = Self {
            encryption: Zeroizing::new([0; KEY_LEN]),
            authentication: Zeroizing::new([0; KEY_LEN]),
        };
        subkeys.encryption.copy_from_slice(&keys[..KEY_LEN]);
        subkeys.authentication.copy_from_slice(&keys[KEY_LEN..]);
        subkeys
    }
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
