//! Wire format v1: `version (1) | nonce (32) | ciphertext | tag (32)`.

use crate::Error;

/// Length of the random nonce in bytes.
pub const NONCE_LEN: usize = 32;
/// Length of the authentication tag in bytes.
pub const TAG_LEN: usize = 32;
/// Number of bytes a message is longer than its plaintext.
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Format version, the first byte of every message.
pub(crate) const VERSION: u8 = 1;
/// Length of the version byte plus the nonce.
pub(crate) const HEADER_LEN: usize = 1 + NONCE_LEN;

/// A parsed, not yet authenticated message.
#[derive(Debug)]
pub(crate) struct Frame<'a> {
    pub(crate) nonce: &'a [u8; NONCE_LEN],
    pub(crate) ciphertext: &'a [u8],
    pub(crate) tag: &'a [u8; TAG_LEN],
}

impl<'a> Frame<'a> {
    /// Splits `message` into its fields. The length is checked before the version.
    pub(crate) fn parse(message: &'a [u8]) -> Result<Self, Error> {
        let (&[version], rest) = message.split_first_chunk().ok_or(Error::TooShort)?;
        let (nonce, rest) = rest.split_first_chunk().ok_or(Error::TooShort)?;
        let (ciphertext, tag) = rest.split_last_chunk().ok_or(Error::TooShort)?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        Ok(Self {
            nonce,
            ciphertext,
            tag,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_fields_at_the_documented_offsets() {
        let mut message = vec![VERSION];
        message.extend_from_slice(&[2; NONCE_LEN]);
        message.extend_from_slice(b"body");
        message.extend_from_slice(&[3; TAG_LEN]);
        let frame = Frame::parse(&message).unwrap();
        assert_eq!(frame.nonce, &[2; NONCE_LEN]);
        assert_eq!(frame.ciphertext, b"body");
        assert_eq!(frame.tag, &[3; TAG_LEN]);
    }

    #[test]
    fn length_is_checked_before_the_version() {
        for len in 0..OVERHEAD {
            let error = Frame::parse(&vec![0; len]).unwrap_err();
            assert_eq!(error, Error::TooShort, "len {len}");
        }
        let error = Frame::parse(&[0; OVERHEAD]).unwrap_err();
        assert_eq!(error, Error::UnsupportedVersion);
    }
}
