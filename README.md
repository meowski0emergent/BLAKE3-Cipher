# BLAKE3-Cipher

Authenticated symmetric encryption built on **BLAKE3 only**: a keyed-hash XOF as stream cipher and a keyed hash as MAC (Encrypt-then-MAC). Written in Rust, `#![forbid(unsafe_code)]`.

> **Status: experimental.** This is a custom construction and has not been independently reviewed. For sensitive data use an established AEAD such as XChaCha20-Poly1305 or AES-GCM.

## Usage

```rust
use blake3_cipher::{Cipher, generate_key};

let key = generate_key()?;                    // 32 random bytes, wiped on drop
let cipher = Cipher::new(&key);

let message = cipher.encrypt(b"attack at dawn", b"header")?;   // plaintext, associated data
let plaintext = cipher.decrypt(&message, b"header")?;
assert_eq!(plaintext, b"attack at dawn");
# Ok::<(), blake3_cipher::Error>(())
```

`encrypt` always draws a fresh random 256-bit nonce from the operating system, there is no way to pass one in. The feature `hazmat` adds `encrypt_with_nonce` for test vectors only. The feature `rayon` processes messages of 1 MiB or more on several threads, the output is byte-identical to the sequential path (see [Performance](#multithreading-feature-rayon)).

## Format

```
message = version (1 byte) | nonce (32) | ciphertext | tag (32)       overhead: 65 bytes
```

- Two keys are derived from the master key: the two halves of one 64-byte BLAKE3 `derive_key` output.
- Keystream: BLAKE3 keyed hash of the nonce, extended with the XOF to the plaintext length.
- Tag: BLAKE3 keyed hash over version, nonce, associated-data length (8 bytes, big endian), associated data and ciphertext.
- Decryption verifies the tag in constant time before it produces any plaintext.

The executable specification is `encrypt()` in [`tools/gen_vectors.py`](tools/gen_vectors.py). It is an independent implementation on the official `blake3` Python package and generates the test vectors the Rust tests check against.

## Security notes

- **Nonce:** random 256 bits, collisions are negligible. The construction does not resist nonce misuse: with `hazmat`, reusing a nonce under one key reveals the XOR of both plaintexts.
- **Master key:** must be uniformly random, for example from `generate_key`. `Cipher::new` accepts any 32 bytes and does no key stretching, so never pass a password or another low-entropy value. Derive the key with a password-hashing function such as Argon2 first.
- **Key commitment:** the 256-bit tag makes it infeasible (about 2^128 work) to craft a message that verifies under two different keys.
- **Wiping:** keys, hashers and keystream buffers are zeroized, best effort only. Rust may leave copies when values move, BLAKE3 does not wipe the temporaries of its hashing functions, with `rayon` such copies can also remain on the stacks of the worker threads, and the decrypted plaintext is returned to the caller unwiped.
- **Not hidden:** the message length. **Not supported:** streaming, the whole message must be in memory.
- BLAKE3 uses 7 rounds of its compression function. Its designers consider that sufficient, but keyed XOF use as a stream cipher has had far less scrutiny than ChaCha20.

## Performance

Throughput in MB/s, encrypt / decrypt, higher is better. All numbers come from one machine and one measurement run on 2026-12-19, so they are comparable with each other. They are indicative only, measure on your own hardware with `cargo bench`.

### Test conditions

- **CPU:** AMD EPYC-Milan Processor as reported by the OS, 6 logical CPUs, AVX2, no AVX-512.
- **System:** Ubuntu 22 (OpenSSL 3.0.2), rustc 1.100.1 (20ddd0171 2026-11-25), `cargo build --release`, no `RUSTFLAGS`, no `target-cpu=native`.
- **Crates:** `blake3` 1.8.9 and `rayon` 1.12.0 as in `Cargo.lock`. The comparison program is separate from this repo and not pinned: `chacha20poly1305` 0.10, `aes-gcm` 0.10 and `aes-gcm-siv` 0.11 at the versions cargo resolved on that day, `blake3_aead` at commit `ee74776`.
- **Method:** one benchmark program for all algorithms, median of 7 samples per case (50 ms below 1 MiB, 200 ms from 1 MiB), mean of 3 rounds. Plaintext is constant bytes, the associated data is empty. Every encryption draws a fresh random nonce: 256 bits for this crate and `blake3_aead`, the native size for the RustCrypto AEADs.
- **Threads:** one thread everywhere except the `rayon` column, which used all 6 threads of the global pool.

### Comparison

| Size | BLAKE3-Cipher | BLAKE3-Cipher, `rayon` | `blake3_aead` | XChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM | AES-256-GCM-SIV |
|---|---|---|---|---|---|---|---|
| 64 B | 77 / 132 | 76 / 132 | 95 / 189 | 39 / 51 | 40 / 52 | 138 / 491 | 99 / 202 |
| 256 B | 189 / 255 | 191 / 259 | 204 / 285 | 150 / 193 | 153 / 200 | 431 / 972 | 327 / 576 |
| 1 KiB | 289 / 321 | 298 / 330 | 293 / 332 | 454 / 546 | 466 / 563 | 915 / 1317 | 792 / 1085 |
| 4 KiB | 399 / 414 | 400 / 415 | 339 / 348 | 913 / 994 | 924 / 1002 | 1282 / 1453 | 1228 / 1352 |
| 64 KiB | 669 / 669 | 666 / 670 | 353 / 353 | 1306 / 1317 | 1324 / 1335 | 1471 / 1488 | 1469 / 1480 |
| 1 MiB | 701 / 702 | 1612 / 1812 | 351 / 352 | 1347 / 1346 | 1347 / 1348 | 1460 / 1464 | 1444 / 1442 |
| 16 MiB | 678 / 671 | 2798 / 3258 | 347 / 345 | 1318 / 1310 | 1318 / 1316 | 1422 / 1426 | 1430 / 1431 |
| 64 MiB | 539 / 540 | 2535 / 2587 | 302 / 303 | 839 / 839 | 825 / 835 | 884 / 896 | 889 / 896 |

- **One thread:** this crate is faster than both ChaCha20 variants up to 256 B and slower from 1 KiB on, at 64 KiB it reaches about half of their speed. AES-256-GCM and AES-256-GCM-SIV are faster at every size measured. The keystream is generated in SIMD parallel only with AVX-512, which this CPU does not have.
- **Against `blake3_aead`** ([`oconnor663/blake3_aead`](https://github.com/oconnor663/blake3_aead), an experimental BLAKE3 AEAD): it is faster at 64 B and 256 B, about equal at 1 KiB, and this crate is about 1.2 times faster at 4 KiB and about 1.8 to 2.0 times faster from 64 KiB on. The two are different constructions. This crate has a 65 byte overhead (32 byte tag), draws a random 256-bit nonce per message and verifies before decrypting. `blake3_aead` has a 16 byte overhead (16 byte tag), takes the nonce from the caller and its author calls its helpers low-efficiency placeholders.
- **OpenSSL as reference:** the RustCrypto crates are not the fastest implementations. `openssl speed` (OpenSSL 3.0.2, one process, no nonce generation) reached about 5.4 GB/s for AES-256-GCM with 1 KiB blocks and 6.0 GB/s with 1 MiB blocks, and about 2.4 GB/s for ChaCha20-Poly1305 with both. Even with 6 threads this crate stays below OpenSSL's AES-256-GCM on one thread, and it exceeds OpenSSL's ChaCha20-Poly1305 on one thread only from 16 MiB on.
- ARM has not been measured.

### Multithreading (feature `rayon`)

Messages of 1 MiB or more are processed on several threads, smaller ones take the sequential path, so the two columns are the same code below 1 MiB. With 6 threads the speedup over one thread is about 2.3 to 2.6 times at 1 MiB, about 4.1 to 4.9 times at 16 MiB and about 4.7 times at 64 MiB.

- The threshold of 1 MiB is a first choice, smaller sizes were not measured with `rayon`.
- This speeds up one large message. With many requests at once the cores are busy anyway, that case was not measured.
- To compare on your own hardware, run `cargo bench --features rayon`.

## Development

```bash
cargo test --all-features
cargo bench                               # add --features blake3/no_avx512 to compare
python3 tools/gen_vectors.py --check      # needs `pip install blake3`
```

Project rules are in [`CLAUDE.md`](CLAUDE.md). Licensed under MIT or Apache-2.0, at your option.
