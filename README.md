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

`encrypt` always draws a fresh random 256-bit nonce from the operating system, there is no way to pass one in. The feature `hazmat` adds `encrypt_with_nonce` for test vectors only.

## Format

```
message = version (1 byte) | nonce (32) | ciphertext | tag (32)       overhead: 65 bytes
```

- Two keys are derived from the master key with BLAKE3 `derive_key` (separate context strings).
- Keystream: BLAKE3 keyed hash of the nonce, extended with the XOF to the plaintext length.
- Tag: BLAKE3 keyed hash over version, nonce, associated-data length (8 bytes, big endian), associated data and ciphertext.
- Decryption verifies the tag in constant time before it produces any plaintext.

The executable specification is `encrypt()` in [`tools/gen_vectors.py`](tools/gen_vectors.py). It is an independent implementation on the official `blake3` Python package and generates the test vectors the Rust tests check against.

## Security notes

- **Nonce:** random 256 bits, collisions are negligible. The construction does not resist nonce misuse: with `hazmat`, reusing a nonce under one key reveals the XOR of both plaintexts.
- **Master key:** must be uniformly random, for example from `generate_key`. `Cipher::new` accepts any 32 bytes and does no key stretching, so never pass a password or another low-entropy value. Derive the key with a password-hashing function such as Argon2 first.
- **Key commitment:** the 256-bit tag makes it infeasible (about 2^128 work) to craft a message that verifies under two different keys.
- **Wiping:** keys, hashers and keystream buffers are zeroized, best effort only. Rust may leave copies when values move, and the decrypted plaintext is returned to the caller unwiped.
- **Not hidden:** the message length. **Not supported:** streaming, the whole message must be in memory.
- BLAKE3 uses 7 rounds of its compression function. Its designers consider that sufficient, but keyed XOF use as a stream cipher has had far less scrutiny than ChaCha20.

## Performance

Throughput in MB/s, encrypt / decrypt, single thread, shared cloud VM with 2 vCPUs (Intel Xeon 2.1 GHz with AVX-512), rustc 1.97, compared with the RustCrypto crates `chacha20poly1305` 0.10 and `aes-gcm` 0.10. Higher is better. Numbers from a VM are indicative, so measure on your own hardware with `cargo bench`.

| Size | BLAKE3-Cipher | BLAKE3-Cipher, no AVX-512 | XChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |
|---|---|---|---|---|---|
| 64 B | 84 / 106 | 67 / 112 | 30 / 36 | 33 / 39 | 144 / 441 |
| 1 KiB | 500 / 590 | 318 / 359 | 373 / 430 | 391 / 448 | 886 / 1184 |
| 1 MiB | 2064 / 2140 | 696 / 736 | 1186 / 1189 | 1200 / 1191 | 1216 / 1240 |
| 16 MiB | 1554 / 1967 | 641 / 630 | 777 / 782 | 756 / 774 | 966 / 1036 |

- BLAKE3 generates the keystream in parallel only with AVX-512. Without it the cipher is slower than XChaCha20-Poly1305 for messages of 1 KiB and more.
- The RustCrypto crates are not the fastest implementations. `openssl speed` on the same machine reached about 12.7 GB/s for AES-256-GCM and 3.5 GB/s for ChaCha20-Poly1305 with 1 MiB blocks, both well ahead of this crate.
- ARM has not been measured.

## Development

```bash
cargo test --all-features
cargo bench                               # add --features blake3/no_avx512 to compare
python3 tools/gen_vectors.py --check      # needs `pip install blake3`
```

Project rules are in [`CLAUDE.md`](CLAUDE.md). Licensed under MIT or Apache-2.0, at your option.
