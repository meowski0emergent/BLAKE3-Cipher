//! Authenticated encryption built on BLAKE3 only.
//!
//! The keystream is the XOF output of BLAKE3 in keyed mode over a random 256-bit nonce.
//! The tag is a keyed BLAKE3 hash over version, nonce, associated data and ciphertext
//! (Encrypt-then-MAC). Both keys are derived from one 256-bit master key.
//!
//! Message format: `version (1) | nonce (32) | ciphertext | tag (32)`.
//!
//! ```
//! use blake3_cipher::{Cipher, generate_key};
//!
//! let key = generate_key()?;
//! let cipher = Cipher::new(&key);
//! let message = cipher.encrypt(b"attack at dawn", b"header")?;
//! assert_eq!(cipher.decrypt(&message, b"header")?, b"attack at dawn");
//! # Ok::<(), blake3_cipher::Error>(())
//! ```
//!
//! This is a custom construction and has not been independently reviewed.
//! Prefer an established AEAD such as XChaCha20-Poly1305 or AES-GCM for sensitive data.

mod cipher;
mod error;
mod format;
mod keys;
mod keystream;
mod mac;
mod random;

pub use cipher::Cipher;
pub use error::Error;
pub use format::{NONCE_LEN, OVERHEAD, TAG_LEN};
pub use keys::{KEY_LEN, generate_key};
