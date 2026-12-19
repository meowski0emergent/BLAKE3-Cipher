//! The message authentication code: keyed BLAKE3 over version, nonce, AAD and ciphertext.

use blake3::Hasher;
use zeroize::{Zeroize, Zeroizing};

use crate::format::VERSION;
use crate::{Error, KEY_LEN, NONCE_LEN, TAG_LEN};

/// Incremental tag computation over one message.
pub(crate) struct Mac(Zeroizing<Hasher>);

impl Mac {
    /// Absorbs everything that precedes the ciphertext. The AAD is length-prefixed.
    pub(crate) fn new(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8]) -> Self {
        let mut hasher = Zeroizing::new(Hasher::new_keyed(key));
        hasher.update(&[VERSION]);
        hasher.update(nonce);
        hasher.update(&(aad.len() as u64).to_be_bytes());
        hasher.update(aad);
        Self(hasher)
    }

    pub(crate) fn update(&mut self, ciphertext: &[u8]) {
        self.0.update(ciphertext);
    }

    #[cfg(feature = "rayon")]
    pub(crate) fn update_rayon(&mut self, ciphertext: &[u8]) {
        self.0.update_rayon(ciphertext);
    }

    pub(crate) fn tag(self) -> [u8; TAG_LEN] {
        *self.0.finalize().as_bytes()
    }

    /// Compares in constant time.
    pub(crate) fn verify(self, tag: &[u8; TAG_LEN]) -> Result<(), Error> {
        // The expected tag of a forged message is secret, so wipe it.
        let mut expected = self.0.finalize();
        let matches = expected == *tag;
        expected.zeroize();
        if matches {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut mac = Mac::new(&[7; KEY_LEN], &[1; NONCE_LEN], aad);
        mac.update(ciphertext);
        mac.tag()
    }

    #[test]
    fn aad_length_is_bound_to_the_tag() {
        assert_ne!(tag(b"x", b"ab"), tag(b"xa", b"b"));
    }

    #[test]
    fn verify_accepts_only_the_matching_tag() {
        let mac = || Mac::new(&[7; KEY_LEN], &[1; NONCE_LEN], b"");
        let mut tag = mac().tag();
        assert_eq!(mac().verify(&tag), Ok(()));
        tag[TAG_LEN - 1] ^= 1;
        assert_eq!(mac().verify(&tag), Err(Error::Authentication));
    }

    #[cfg(feature = "rayon")]
    #[test]
    fn rayon_tag_equals_sequential_tag() {
        let ciphertext: Vec<u8> = (0..=250).cycle().take(3 * 256 * 1024 + 7).collect();
        let mut parallel = Mac::new(&[7; KEY_LEN], &[1; NONCE_LEN], b"aad");
        parallel.update_rayon(&ciphertext);
        let mut sequential = Mac::new(&[7; KEY_LEN], &[1; NONCE_LEN], b"aad");
        sequential.update(&ciphertext);
        assert_eq!(parallel.tag(), sequential.tag());
    }
}
