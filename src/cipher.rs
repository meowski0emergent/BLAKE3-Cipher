//! The public encryption API: composes format, keys, keystream and MAC (Encrypt-then-MAC).

use core::fmt;

use crate::format::{Frame, HEADER_LEN, VERSION};
use crate::keys::Subkeys;
use crate::mac::Mac;
use crate::{Error, KEY_LEN, NONCE_LEN, OVERHEAD, keystream, random};

/// Encrypts and decrypts messages under one master key. The derived keys are wiped on drop.
pub struct Cipher {
    subkeys: Subkeys,
}

impl fmt::Debug for Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cipher").finish_non_exhaustive()
    }
}

impl Cipher {
    /// Derives the encryption and authentication keys from the master key.
    ///
    /// The key must be uniformly random, see [`generate_key`](crate::generate_key). It is not
    /// stretched, so never pass a password or another low-entropy value.
    #[must_use]
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        Self {
            subkeys: Subkeys::derive(key),
        }
    }

    /// Encrypts `plaintext` with a fresh random nonce and authenticates `aad` along with it.
    /// The result is `plaintext.len() + OVERHEAD` bytes long.
    ///
    /// # Errors
    /// Returns [`Error::Random`] if the operating system cannot provide a nonce.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let mut nonce = [0u8; NONCE_LEN];
        random::fill(&mut nonce)?;
        Ok(self.seal(&nonce, plaintext, aad))
    }

    /// Like [`Cipher::encrypt`] with a caller-chosen nonce, for test vectors only.
    ///
    /// Reusing a nonce under the same key reveals the XOR of both plaintexts.
    #[cfg(feature = "hazmat")]
    #[must_use]
    pub fn encrypt_with_nonce(
        &self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Vec<u8> {
        self.seal(nonce, plaintext, aad)
    }

    /// Verifies the tag, then decrypts. No plaintext is produced if verification fails.
    ///
    /// # Errors
    /// Returns [`Error::TooShort`], [`Error::UnsupportedVersion`] or [`Error::Authentication`].
    pub fn decrypt(&self, message: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        let frame = Frame::parse(message)?;

        let mut mac = Mac::new(&self.subkeys.authentication, frame.nonce, aad);
        mac.update(frame.ciphertext);
        mac.verify(frame.tag)?;

        let mut plaintext = vec![0; frame.ciphertext.len()];
        keystream::apply(
            &self.subkeys.encryption,
            frame.nonce,
            frame.ciphertext,
            &mut plaintext,
            |_| {},
        );
        Ok(plaintext)
    }

    fn seal(&self, nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut message = vec![0; plaintext.len() + OVERHEAD];
        message[0] = VERSION;
        message[1..HEADER_LEN].copy_from_slice(nonce);
        let (ciphertext, tag) = message[HEADER_LEN..].split_at_mut(plaintext.len());

        let mut mac = Mac::new(&self.subkeys.authentication, nonce, aad);
        keystream::apply(
            &self.subkeys.encryption,
            nonce,
            plaintext,
            ciphertext,
            |chunk| mac.update(chunk),
        );
        tag.copy_from_slice(&mac.tag());
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Catches swapped subkeys even without the `hazmat` reference vectors.
    #[test]
    fn keystream_uses_the_encryption_subkey() {
        let cipher = Cipher::new(&[7; KEY_LEN]);
        let nonce = [9; NONCE_LEN];
        let message = cipher.seal(&nonce, &[0; 100], b"");

        let mut expected = [0; 100];
        keystream::apply(
            &cipher.subkeys.encryption,
            &nonce,
            &[0; 100],
            &mut expected,
            |_| {},
        );
        assert_eq!(message[HEADER_LEN..HEADER_LEN + 100], expected);
    }
}
