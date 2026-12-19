//! The stream cipher: BLAKE3 in keyed mode over the nonce, extended with the XOF.

use blake3::Hasher;
use zeroize::Zeroizing;

use crate::{KEY_LEN, NONCE_LEN};

// Large enough for BLAKE3's SIMD parallelism, small enough to stay in cache.
const CHUNK_LEN: usize = 256 * 1024;

/// Messages from this length on take the parallel path of the `rayon` feature.
// shortcut: 1 MiB is where the measured speedup was already above 2x, smaller values are untested,
// lower it after measuring 128-512 KiB.
#[cfg(feature = "rayon")]
pub(crate) const PARALLEL_MIN: usize = 1 << 20;

/// Like [`apply`], but each chunk is generated on any thread by seeking the XOF to its offset, so
/// the output is identical. Nothing is handed to the MAC per chunk, the caller hashes it afterwards.
#[cfg(feature = "rayon")]
pub(crate) fn apply_parallel(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    input: &[u8],
    output: &mut [u8],
) {
    use rayon::prelude::*;

    assert_eq!(input.len(), output.len());
    let mut hasher = Zeroizing::new(Hasher::new_keyed(key));
    hasher.update(nonce);
    let stream = Zeroizing::new(hasher.finalize_xof());
    input
        .par_chunks(CHUNK_LEN)
        .zip(output.par_chunks_mut(CHUNK_LEN))
        .enumerate()
        .for_each(|(index, (chunk, out))| {
            let mut reader = Zeroizing::new((*stream).clone());
            reader.set_position((index * CHUNK_LEN) as u64);
            reader.fill(out);
            out.iter_mut()
                .zip(chunk)
                .for_each(|(out, input)| *out ^= input);
        });
}

/// XORs `input` with the keystream of (`key`, `nonce`) into `output`, which must be as long as
/// `input`, and hands each finished chunk of `output` to `emit`.
///
/// The keystream is generated straight into `output`, so no copy of it outlives this call.
pub(crate) fn apply(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    input: &[u8],
    output: &mut [u8],
    mut emit: impl FnMut(&[u8]),
) {
    assert_eq!(input.len(), output.len());
    let mut hasher = Zeroizing::new(Hasher::new_keyed(key));
    hasher.update(nonce);
    let mut stream = Zeroizing::new(hasher.finalize_xof());
    for (chunk, out) in input.chunks(CHUNK_LEN).zip(output.chunks_mut(CHUNK_LEN)) {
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

        let mut actual = vec![0; len];
        let mut emitted = Vec::new();
        apply(&key, &nonce, &vec![0; len], &mut actual, |chunk| {
            emitted.extend_from_slice(chunk);
        });
        assert_eq!(emitted, actual);

        let mut expected = vec![0; len];
        Hasher::new_keyed(&key)
            .update(&nonce)
            .finalize_xof()
            .fill(&mut expected);
        assert_eq!(actual, expected);
    }

    #[cfg(feature = "rayon")]
    #[test]
    fn parallel_equals_sequential() {
        let key = [7; KEY_LEN];
        let nonce = [9; NONCE_LEN];
        let input: Vec<u8> = (0..=250).cycle().take(3 * CHUNK_LEN + 7).collect();

        let mut sequential = vec![0; input.len()];
        apply(&key, &nonce, &input, &mut sequential, |_| {});
        let mut parallel = vec![0; input.len()];
        apply_parallel(&key, &nonce, &input, &mut parallel);
        assert_eq!(parallel, sequential);
    }
}
