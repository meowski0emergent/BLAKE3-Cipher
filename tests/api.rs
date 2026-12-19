//! Behaviour of the public API.

use blake3_cipher::{Cipher, Error, KEY_LEN, NONCE_LEN, OVERHEAD, generate_key};

const CHUNK_LEN: usize = 256 * 1024;

fn cipher() -> Cipher {
    Cipher::new(&[7; KEY_LEN])
}

#[test]
fn roundtrip_across_chunk_boundaries() {
    let cipher = cipher();
    for len in [
        0,
        1,
        31,
        32,
        33,
        63,
        64,
        65,
        1000,
        CHUNK_LEN - 1,
        CHUNK_LEN,
        CHUNK_LEN + 1,
        3 * CHUNK_LEN + 7,
    ] {
        let plaintext: Vec<u8> = (0..=250).cycle().take(len).collect();
        for aad in [&b""[..], &b"header"[..]] {
            let message = cipher.encrypt(&plaintext, aad).unwrap();
            assert_eq!(message.len(), len + OVERHEAD);
            assert_eq!(
                cipher.decrypt(&message, aad).unwrap(),
                plaintext,
                "len {len}"
            );
        }
    }
}

// Large enough for the `rayon` feature to take its parallel path.
#[test]
fn large_message_roundtrip_and_tamper() {
    let cipher = cipher();
    let plaintext: Vec<u8> = (0..=250).cycle().take(2 * 1024 * 1024 + 7).collect();
    let message = cipher.encrypt(&plaintext, b"aad").unwrap();
    assert_eq!(cipher.decrypt(&message, b"aad").unwrap(), plaintext);
    for position in [
        1,
        OVERHEAD,
        message.len() / 2,
        message.len() - 33,
        message.len() - 1,
    ] {
        let mut modified = message.clone();
        modified[position] ^= 1;
        assert_eq!(
            cipher.decrypt(&modified, b"aad"),
            Err(Error::Authentication),
            "byte {position}"
        );
    }
}

#[test]
fn generated_key_works() {
    let cipher = Cipher::new(&generate_key().unwrap());
    let message = cipher.encrypt(b"x", b"").unwrap();
    assert_eq!(cipher.decrypt(&message, b"").unwrap(), b"x");
}

#[test]
fn every_modified_byte_is_rejected() {
    let cipher = cipher();
    let message = cipher.encrypt(b"some secret plaintext", b"aad").unwrap();
    for position in 0..message.len() {
        let mut modified = message.clone();
        modified[position] ^= 1;
        let expected = if position == 0 {
            Error::UnsupportedVersion
        } else {
            Error::Authentication
        };
        assert_eq!(
            cipher.decrypt(&modified, b"aad"),
            Err(expected),
            "byte {position}"
        );
    }
}

#[test]
fn wrong_key_aad_and_length_are_rejected() {
    let cipher = cipher();
    let message = cipher.encrypt(b"plaintext", b"aad").unwrap();
    assert_eq!(
        Cipher::new(&[8; KEY_LEN]).decrypt(&message, b"aad"),
        Err(Error::Authentication)
    );
    assert_eq!(
        cipher.decrypt(&message, b"other"),
        Err(Error::Authentication)
    );
    assert_eq!(
        cipher.decrypt(&message[..message.len() - 1], b"aad"),
        Err(Error::Authentication)
    );
    let mut extended = message.clone();
    extended.push(0);
    assert_eq!(
        cipher.decrypt(&extended, b"aad"),
        Err(Error::Authentication)
    );
    for len in 0..OVERHEAD {
        assert_eq!(
            cipher.decrypt(&message[..len], b"aad"),
            Err(Error::TooShort)
        );
    }
}

#[test]
fn nonces_are_fresh() {
    let cipher = cipher();
    let a = cipher.encrypt(b"x", b"").unwrap();
    let b = cipher.encrypt(b"x", b"").unwrap();
    assert_ne!(a[1..=NONCE_LEN], b[1..=NONCE_LEN]);
}

#[test]
fn debug_does_not_print_keys() {
    assert_eq!(format!("{:?}", cipher()), "Cipher { .. }");
}
