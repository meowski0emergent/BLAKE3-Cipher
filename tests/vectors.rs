//! Known-answer tests. The vectors come from the independent Python implementation in
//! `tools/gen_vectors.py`, not from this crate.

use blake3_cipher::{Cipher, KEY_LEN, NONCE_LEN, OVERHEAD};
use serde_json::Value;

fn field<const N: usize>(vector: &Value, name: &str) -> [u8; N] {
    hex::decode(vector[name].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn matches_reference_vectors() {
    let data: Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    assert_eq!(data["format_version"], 2);
    let vectors = data["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 10);

    for vector in vectors {
        let key: [u8; KEY_LEN] = field(vector, "key");
        let nonce: [u8; NONCE_LEN] = field(vector, "nonce");
        let aad = hex::decode(vector["aad"].as_str().unwrap()).unwrap();
        let len = usize::try_from(vector["plaintext_len"].as_u64().unwrap()).unwrap();
        let plaintext: Vec<u8> = (0..=250).cycle().take(len).collect();

        let cipher = Cipher::new(&key);
        let message = cipher.encrypt_with_nonce(&nonce, &plaintext, &aad);

        assert_eq!(message.len(), len + OVERHEAD);
        assert_eq!(
            blake3::hash(&message).to_hex().as_str(),
            vector["message_blake3"].as_str().unwrap(),
            "len {len}"
        );
        if let Some(expected) = vector["message"].as_str() {
            assert_eq!(hex::encode(&message), expected, "len {len}");
        }
        assert_eq!(
            cipher.decrypt(&message, &aad).unwrap(),
            plaintext,
            "len {len}"
        );
    }
}
