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

Throughput in MB/s, encrypt / decrypt, higher is better. All numbers were measured on 2026-12-19 on the same machine, so they are comparable with each other. They come from a shared cloud VM and are indicative only, measure on your own hardware with `cargo bench`.

### Test conditions

- **CPU:** Intel Xeon (reported as `Intel(R) Xeon(R) Processor`, family 6, model 207, stepping 2, nominal 2.10 GHz), KVM guest, 2 vCPUs with 1 thread per core, L1d 96 KiB and L2 4 MiB (2 instances), L3 260 MiB (1 instance, shared host cache). Instruction sets seen by the guest: AVX2, AVX-512 (F, DQ, CD, BW, VL, IFMA, VBMI, VBMI2, VNNI, BITALG, VPOPCNTDQ, BF16, FP16), AES-NI, VAES, PCLMULQDQ, SHA-NI. The actual clock speed is not exposed to the guest.
- **System:** Ubuntu 24.04.5, Linux 6.18.44, 7.8 GiB RAM.
- **Toolchain:** rustc 1.97.0 (2d8144b78, 2026-07-07), `cargo bench` default release profile, no `RUSTFLAGS`, no `target-cpu=native`.
- **Crates:** `blake3` 1.8.9, `chacha20poly1305` 0.10.1, `aes-gcm` 0.10.3, all from `Cargo.lock`.
- **Method:** one thread, two runs per case taken alternately, mean of the two. Runs of the same case differed by 10 % or less (shared VM).
- **No AVX-512:** `--features blake3/no_avx512` removes the AVX-512 code paths of BLAKE3. The other crates are not affected by it.

### Against ChaCha20-Poly1305 and AES-256-GCM

Measured with `benches/throughput.rs`.

| Size | BLAKE3-Cipher | BLAKE3-Cipher, no AVX-512 | XChaCha20-Poly1305 | ChaCha20-Poly1305 | AES-256-GCM |
|---|---|---|---|---|---|
| 64 B | 82 / 128 | 77 / 119 | 31 / 36 | 33 / 39 | 146 / 448 |
| 1 KiB | 564 / 656 | 340 / 386 | 362 / 422 | 386 / 445 | 880 / 1182 |
| 1 MiB | 2181 / 2362 | 712 / 718 | 1210 / 1202 | 1204 / 1196 | 1222 / 1256 |
| 16 MiB | 1770 / 2168 | 615 / 628 | 974 / 1052 | 1003 / 1062 | 1104 / 1082 |

- BLAKE3 generates the keystream in parallel only with AVX-512. Without it the cipher is slower than both ChaCha20 variants from 1 KiB on.
- AES-256-GCM is faster than this crate for messages up to 1 KiB, even with AVX-512.
- The RustCrypto crates are not the fastest implementations. `openssl speed` (OpenSSL 3.0.13) on the same machine reached about 12.7 GB/s for AES-256-GCM and 3.5 GB/s for ChaCha20-Poly1305 with 1 MiB blocks, both well ahead of this crate.

### Against `blake3_aead`

[`oconnor663/blake3_aead`](https://github.com/oconnor663/blake3_aead) (commit `ee74776`, 2026-06-21) is an experimental BLAKE3 AEAD by a BLAKE3 author. Its own benchmark file `rust/benches/bench.rs` was used unchanged: random input at random page offsets, with sizes of 48 B, 1 KiB and 16 KiB. Only the cipher calls were replaced by this crate's API. It needs nightly, so it ran on stable with `RUSTC_BOOTSTRAP=1`. Both sides used `blake3` 1.8.9.

| Size | BLAKE3-Cipher | `blake3_aead` | BLAKE3-Cipher, no AVX-512 | `blake3_aead`, no AVX-512 |
|---|---|---|---|---|
| 48 B | 64 / 102 | 283 / 280 | 62 / 95 | 232 / 234 |
| 1 KiB | 572 / 682 | 477 / 478 | 354 / 392 | 383 / 386 |
| 16 KiB | 1688 / 1758 | 498 / 499 | 654 / 668 | 406 / 404 |

- The two are different constructions and not equal in what they do. This crate has a 65 byte overhead (32 byte tag), draws a random 256-bit nonce per message and verifies before decrypting. `blake3_aead` has a 16 byte overhead (16 byte tag), takes the nonce from the caller (the benchmark passes an empty one and an empty AAD) and its author calls its helpers low-efficiency placeholders.
- About 280 ns of the 740 ns for a 48 byte encrypt here is the random nonce (with a fixed nonce it took 460 ns). That is why `blake3_aead` is faster for tiny messages.
- For large messages this crate is about 3.4 times faster with AVX-512 and about 1.6 times faster without it. At 1 KiB it is about 1.2 times faster when encrypting and 1.4 times when decrypting with AVX-512, and about equal without it.
- ARM and AVX2-only x86 have not been measured.

### Multithreading (feature `rayon`)

Throughput in MB/s, encrypt / decrypt, higher is better. These numbers come from a different machine than the tables above and are only comparable with each other. Messages below 1 MiB take the sequential path, so the 256 KiB row is the same code in both columns.

Test conditions:

- **CPU:** AMD EPYC-Milan Processor as reported by the OS, 6 logical CPUs, AVX2, no AVX-512. The keystream is therefore not generated in SIMD parallel, which is why one thread is slower than on the AVX-512 machine above.
- **System:** Ubuntu 22, rustc 1.100.1 (20ddd0171 2026-11-25), `cargo build --release`, no `RUSTFLAGS`, `blake3` 1.8.9 and `rayon` 1.12.0 from `Cargo.lock`. Measured on 2026-12-19.
- **Method:** median of 7 samples of 200 ms per case, mean of 3 rounds with both builds taken alternately. `rayon` used all 6 threads of the global pool.

| Size | 1 thread | `rayon`, 6 threads |
|---|---|---|
| 256 KiB | 699 / 699 | 700 / 702 |
| 1 MiB | 698 / 704 | 1501 / 1744 |
| 4 MiB | 695 / 705 | 2334 / 2665 |
| 16 MiB | 680 / 672 | 2766 / 3192 |
| 64 MiB | 538 / 540 | 2451 / 2530 |

- The speedup is about 2x at 1 MiB and 4x to 5x from 16 MiB on.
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
