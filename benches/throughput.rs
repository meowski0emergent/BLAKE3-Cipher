//! Encrypt and decrypt speed compared with established AEADs, single-threaded unless
//! `--features rayon` lets BLAKE3-Cipher use several threads from 1 MiB on.
//!
//! `cargo bench` prints a table. Without AVX-512: `cargo bench --features blake3/no_avx512`.

use std::hint::black_box;
use std::time::{Duration, Instant};

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use blake3_cipher::{Cipher, KEY_LEN};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};

const SIZES: [usize; 4] = [64, 1024, 1024 * 1024, 16 * 1024 * 1024];
const SAMPLES: usize = 7;
const SAMPLE_TIME: Duration = Duration::from_millis(100);

/// Median throughput in MB/s of `operation`, which processes `size` bytes per call.
fn measure(size: usize, mut operation: impl FnMut()) -> f64 {
    let bytes = f64::from(u32::try_from(size).expect("benchmark sizes fit in u32"));
    let mut samples: Vec<f64> = (0..SAMPLES)
        .map(|_| {
            let start = Instant::now();
            let mut calls = 0u32;
            while start.elapsed() < SAMPLE_TIME {
                operation();
                calls += 1;
            }
            bytes * f64::from(calls) / start.elapsed().as_secs_f64() / 1e6
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[SAMPLES / 2]
}

/// Measures a `RustCrypto` AEAD. Each encryption draws a fresh nonce, like `Cipher::encrypt`.
fn aead<A: Aead + AeadCore + KeyInit>(plaintext: &[u8]) -> (f64, f64) {
    let cipher = A::new(&A::generate_key(OsRng));
    let encrypt = measure(plaintext.len(), || {
        let nonce = A::generate_nonce(OsRng);
        black_box(cipher.encrypt(&nonce, black_box(plaintext)).unwrap());
    });
    let nonce = A::generate_nonce(OsRng);
    let message = cipher.encrypt(&nonce, plaintext).unwrap();
    let decrypt = measure(plaintext.len(), || {
        black_box(cipher.decrypt(&nonce, black_box(&message[..])).unwrap());
    });
    (encrypt, decrypt)
}

fn blake3_cipher(plaintext: &[u8]) -> (f64, f64) {
    let cipher = Cipher::new(&[7; KEY_LEN]);
    let encrypt = measure(plaintext.len(), || {
        black_box(cipher.encrypt(black_box(plaintext), b"").unwrap());
    });
    let message = cipher.encrypt(plaintext, b"").unwrap();
    let decrypt = measure(plaintext.len(), || {
        black_box(cipher.decrypt(black_box(&message), b"").unwrap());
    });
    (encrypt, decrypt)
}

fn main() {
    println!("| Size | Algorithm | Encrypt MB/s | Decrypt MB/s |");
    println!("|---|---|---|---|");
    for size in SIZES {
        let plaintext = vec![0x5a; size];
        for (name, (encrypt, decrypt)) in [
            ("BLAKE3-Cipher", blake3_cipher(&plaintext)),
            ("XChaCha20-Poly1305", aead::<XChaCha20Poly1305>(&plaintext)),
            ("ChaCha20-Poly1305", aead::<ChaCha20Poly1305>(&plaintext)),
            ("AES-256-GCM", aead::<Aes256Gcm>(&plaintext)),
        ] {
            println!("| {size} B | {name} | {encrypt:.0} | {decrypt:.0} |");
        }
    }
}
