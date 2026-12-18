//! The stream cipher: BLAKE3 in keyed mode over the nonce, extended with the XOF.

use blake3::Hasher;
use zeroize::Zeroizing;

use crate::{KEY_LEN, NONCE_LEN};

// Large enough for BLAKE3's SIMD parallelism, small enough to stay in cache.
const CHUNK_LEN: usize = 64 * 1024;

/// XORs `input` with the keystream of (`key`, `nonce`) and hands each result chunk to `emit`.
pub(crate) fn apply(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    input: &[u8],
    mut emit: impl FnMut(&[u8]),
) {
    let mut hasher = Zeroizing::new(Hasher::new_keyed(key));
    hasher.update(nonce);
    let mut stream = Zeroizing::new(hasher.finalize_xof());
    let mut buffer = Zeroizing::new(vec![0u8; input.len().min(CHUNK_LEN)]);
    for chunk in input.chunks(CHUNK_LEN) {
        let out = &mut buffer[..chunk.len()];
        stream.fill(out);
        out.iter_mut()
            .zip(chunk)
            .for_each(|(out, input)| *out ^= input);
        emit(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A roundtrip cannot catch a wrong continuation, so compare against one single XOF read.
    #[test]
    fn continues_across_chunks() {
        let key = [7; KEY_LEN];
        let nonce = [9; NONCE_LEN];
        let len = 3 * CHUNK_LEN + 7;

        let mut actual = Vec::new();
        apply(&key, &nonce, &vec![0; len], |chunk| {
            actual.extend_from_slice(chunk);
        });

        let mut expected = vec![0; len];
        Hasher::new_keyed(&key)
            .update(&nonce)
            .finalize_xof()
            .fill(&mut expected);
        assert_eq!(actual, expected);
    }
}
