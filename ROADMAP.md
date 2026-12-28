# ec_utils Roadmap

This document outlines planned enhancements, cryptographic extensions, and architectural improvements for `ec_utils`.

---

## 1. Batch Signature Verification (Ed25519) `[Completed]`

- **Standard**: [RFC 8032 §5.1.7](https://datatracker.ietf.org/doc/html/rfc8032#section-5.1.7) / libsodium batch verification.
- **Implementation**:
  - `ecu_eddsa:sign_verify_batch/1`: Verifies a list of `{Sig, Msg, PK}` tuples in a single pass.
  - `ecu_ed25519:multi_scalar_mul/1`: Interleaved windowed Straus multi-scalar multiplication algorithm sharing group doublings across all batch points.
- **Mechanism**:
  Sample independent 128-bit random weights $z_1, \dots, z_M$ and verify the joint linear relation:
  $$8 \left( \sum_{i=1}^M z_i \cdot R_i + \sum_{i=1}^M (z_i k_i \pmod L) \cdot A_i - \left(\sum_{i=1}^M z_i s_i \pmod L\right) \cdot B \right) = \mathcal{O}$$
- **Measured Speedup**: **~2.3× higher throughput** for batches of 32 signatures (846 µs/sig $\rightarrow$ 368 µs/sig).

---

## 2. BIP-340 Schnorr Signatures (secp256k1 / Bitcoin Taproot) `[Completed]`

- **Standard**: [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki) (64-byte Schnorr signatures for secp256k1).
- **Implementation**:
  - `ecu_schnorr`: Complete BIP-340 implementation (`sign_keypair/0`, `sign/2,3`, `verify/3`, `lift_x/1`, `tagged_hash/2`).
  - Tested against all 19 official [BIP-340 CSV test vectors](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv).
- **Features**:
  - 32-byte $x$-only public keys (eliminating point decompression ambiguity).
  - Provably secure, non-malleable 64-byte $(r, s)$ signatures.
  - Tagged SHA-256 hashes (`BIP0340/challenge`, `BIP0340/aux`, `BIP0340/nonce`).
  - Foundation for multi-signatures (MuSig) and FROST threshold signatures on secp256k1.

---

## 3. FROST: Flexible Round-Optimized Schnorr Threshold Signatures (RFC 9591 & BIP-340) `[Completed for Ed25519, secp256k1, and Ed448]`

- **Standard**: [RFC 9591](https://datatracker.ietf.org/doc/html/rfc9591) / Komlo & Goldberg (2020) & [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki).
- **Goal**: Implement threshold multi-party signing ($t$-of-$n$) where any threshold subset of participants cooperatively produces standard Schnorr signatures indistinguishable from a single signer.
- **Ciphersuites**:
  - **Stage 1: `FROST(Ed25519, SHA-512)` `[Completed]`**: Produces standard 64-byte Ed25519 signatures verifiable with `ecu_eddsa`.
  - **Stage 2: `FROST(secp256k1, SHA-256)` & `bip340` `[Completed]`**: Produces standard RFC 9591 65-byte signatures and BIP-340 64-byte $x$-only Taproot signatures verifiable with `ecu_schnorr`.
  - **Stage 3: `FROST(Ed448, SHAKE256)` `[Completed]`**: Threshold signing for the Ed448 Goldilocks curve using SHAKE256 XOF, producing standard 114-byte signatures ($R \parallel z$) verifiable with `ecu_eddsa448`.
- **Protocol Features**:
  - Two-Round Signing: Nonce commitment generation (Round 1) and signature share aggregation (Round 2) using binding factors to prevent ROS/forgery attacks.
  - Two-Round Distributed Key Generation (DKG) with Schnorr Proof of Knowledge (PoK) and Feldman verifiable secret sharing (VSS).
  - Validated against official RFC 9591 Appendix E.1, E.2, and E.5 test vectors, plus BIP-340 threshold verification.

---

## 4. Diffie-Hellman Key Exchange (X25519, X448, secp256k1 / RFC 7748) `[Completed]`

- **Standard**: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748) (Curve25519 & Curve448 Diffie-Hellman) and SEC 1 §3.3.1 (secp256k1 ECDH).
- **Goal**: Enable pure-Erlang key agreement and shared secret derivation.
- **Features `[Completed]`**:
  - Point conversion between Ed25519 (twisted Edwards) and Curve25519 (Montgomery) via birational equivalence:
    $$u = \frac{1 + y}{1 - y}$$
  - Montgomery ladder scalar multiplication on the $u$-coordinate (constant number of field operations) for both X25519 and X448.
  - Interoperability with standard Curve25519 and Curve448 implementations (`crypto:compute_key` as an oracle).
  - RFC 7748 Section 6.1 (X25519) and Section 6.2 (X448) test vector compliance (Alice/Bob and 1,000-iteration tests).
  - secp256k1 ECDH with support for compressed, uncompressed, and affine point inputs.

---

## 5. Ed448 / Curve448 (Goldilocks Curve / RFC 7748 & RFC 8032) `[Completed]`

- **Standard**: [RFC 7748](https://datatracker.ietf.org/doc/html/rfc7748) (X448 key exchange) and [RFC 8032](https://datatracker.ietf.org/doc/html/rfc8032) (Ed448 digital signatures).
- **Goal**: High-security (~224-bit security level) elliptic curve cryptography based on the Goldilocks prime $p = 2^{448} - 2^{224} - 1$.
- **Features**:
  - **Ed448 Signatures `[Completed]`**:
    - `ecu_ed448`: Projective Edwards curve arithmetic ($x^2 + y^2 = 1 + d x^2 y^2$, $d = -39081$), comb table base-point scalar multiplication (114 windows), windowed scalar multiplication, dual-base multiplication, and interleaved Straus multi-scalar multiplication (MSM).
    - `ecu_eddsa448`: Complete RFC 8032 Ed448 signing and verification with Keccak SHAKE256 XOF, context string support ($0 \le |C| \le 255$), and batch signature verification.
    - Verified against all RFC 8032 Section 7.4 test vectors and cross-checked against OTP `crypto` as an oracle.
  - **X448 Key Exchange `[Completed]`**: Montgomery ladder over Curve448 for X448 key agreement (`ecu_ecdh:x448/2`, `ecu_ecdh:compute_key/3`).
  - **FROST(Ed448, SHAKE256) `[Completed]`**: Threshold signing for Ed448.

---

## 6. Pure-Erlang Keccak-256 & SHA-3 (Zero External Dependencies) `[Completed]`

- **Standard**: Keccak Sponge Function Family / FIPS 202 (SHA-3, SHAKE) & Ethereum Keccak-256.
- **Goal**: Implement pure-Erlang Keccak-f[1600] state permutations to eliminate the `erlang-sha3` C NIF dependency.
- **Features `[Completed]`**:
  - `ecu_keccak`: Pure-Erlang Keccak-256 (pad `0x01` / Ethereum format), NIST SHA3-224/256/384/512 (pad `0x06`), and SHAKE128/256 XOF.
  - Zero external production dependencies (`{deps, []}` in `rebar.config`).
  - Seamless zero-dependency address recovery in `ecu_crypto:eth_recover/2` and Ethereum signing.
  - Optimized direct binary padding, zero-bignum state pipeline, and fused 4-round permutation achieving ~80.7 µs/op.
  - Test vectors and differential testing against OTP `crypto` and `ecu_rustcrypto_nif`.

---

## 7. BIP-327: MuSig2 (Simple Two-Round Schnorr Multi-Signatures) `[Completed]`

- **Standard**: [BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki) (MuSig2 multi-signatures for BIP-340) and Ed25519 MuSig2.
- **Goal**: Enable compact $n$-of-$n$ Schnorr multi-signatures aggregated into standard 64-byte BIP-340 or Ed25519 signatures.
- **Features `[Completed]`**:
  - `ecu_musig2`: Pure-Erlang MuSig2 implementation supporting both `bip340` (secp256k1 default) and `ed25519`:
    - `key_agg/1,2`, `key_agg_pubkey/1,2`, `key_agg_coeff/2,3`: Key aggregation with rogue-key attack resistance, second-unique-key handling, and duplicate public key handling.
    - `nonce_gen/0,1,2`: Secure nonce generation (pair of secret/public nonces).
    - `nonce_agg/1,2`: Nonce aggregation into a combined public nonce.
    - `sign_partial/5,6`: Partial signing bound to aggregate key, aggregate nonce, and message.
    - `verify_partial/6,7`: Verification of individual partial signatures prior to aggregation.
    - `aggregate_partial/4,5`: Aggregation of partial signatures into standard 64-byte Schnorr signatures with optional tweak accumulator support.
  - Optional reference NIF `ecu_musig2_nif` wrapping the official Rust `musig2` crate (`make musig2_reference`).
  - Unit tests (`musig2_tests.erl`) and property-based differential tests (`musig2_eqc.erl`) cross-verifying pure Erlang vs Rust `musig2`.


---

## 8. Hierarchical Deterministic (HD) Wallets (BIP-32, BIP-44, SLIP-0010) & BIP-39 `[Completed]`

- **Standard**: [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki), [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki), [BIP-44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki), [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md), and [AEX-10](https://github.com/aeternity/AEXs/blob/master/AEXS/aex-10.md).
- **Goal**: Pure-Erlang hierarchical deterministic wallet key derivation and mnemonic seed generation for secp256k1 and Ed25519 with zero external dependencies.
- **Features `[Completed]`**:
  - `ecu_bip39`: Pure-Erlang BIP-39 mnemonic phrase generation, validation, and seed derivation:
    - Mnemonic generation from 128–256 bit entropy or 12–24 words (`generate_mnemonic/1,2`).
    - Bidirectional conversion between entropy and mnemonic phrases (`entropy_to_mnemonic/1,2`, `mnemonic_to_entropy/1,2`).
    - Structure, checksum, and dictionary validation (`validate_mnemonic/1,2`).
    - PBKDF2-HMAC-SHA512 seed derivation (2,048 rounds) with UTF-8 NFKD normalization (`mnemonic_to_seed/1,2`).
    - Direct bridge to HD master key (`mnemonic_to_master_key/2,3`).
  - `ecu_bip39_words`: Embedded official 2,048 English wordlist with $O(1)$ lookups and zero filesystem dependencies.
  - `ecu_base58`: High-performance pure-Erlang Base58 and Base58Check encoding and decoding using Radix-$58^{10}$ chunking (~3.5–3.6 µs/op encode/decode; ~5.5–6.0 µs/op Base58Check).
  - `ecu_hd`: Complete BIP-32 and SLIP-0010 implementation:
    - Master key derivation from seeds (`master_key/2`).
    - Private and public child key derivation (`ckd_priv/2`, `ckd_pub/2`) for secp256k1 (~172 µs/op priv, ~205 µs/op pub).
    - Hardened-only child derivation for Ed25519 per SLIP-0010 (~163 µs/op).
    - Extended key serialization (`xprv`, `xpub`) with Base58Check encoding (`to_base58/1,2`, `from_base58/1`).
    - Flexible derivation paths (`derive_path/2`, `derive_path_from_seed/3`), supporting `m/44'/0'/0'/0/0`, `m/44H/457H/0H`, and `M/0/1`.
    - BIP-44 shortcut (`derive_bip44/5,6`) and Aeternity AEX-10 shortcut (`derive_aex10/3,4`).
  - Unit tests (`hd_tests.erl`, `bip39_tests.erl`) covering official BIP-32 test vectors 1–4, SLIP-0010 vectors, AEX-10 test vectors, and all 24 Trezor BIP-39 test vectors.
  - Property tests (`hd_eqc.erl`, `bip39_eqc.erl`) verifying Base58 round-trips, mnemonic entropy round-trips, tamper resistance, and public vs private derivation equivalence.

---

## 9. Hash-to-Curve (RFC 9380) `[Completed]` & Verifiable Random Functions (VRF / RFC 9381) `[Completed]`

- **Standard**: [RFC 9380](https://datatracker.ietf.org/doc/html/rfc9380) (Hashing to Elliptic Curves) and [RFC 9381](https://datatracker.ietf.org/doc/html/rfc9381) (Verifiable Random Functions).
- **Goal**: Map arbitrary byte strings deterministically to curve points and evaluate verifiable pseudorandom proofs.
- **Features `[Completed]`**:
  - `ecu_h2c`: Simplified SWU on 3-isogenous curve with rational map (secp256k1), Elligator 2 on Montgomery Curve25519 with cofactor clearing (edwards25519), and Elligator 2 on Montgomery Curve448 with degree-4 isogeny (edwards448).
  - `ecu_vrf`: Pure-Erlang RFC 9381 Elliptic Curve Verifiable Random Functions:
    - `ECVRF-EDWARDS25519-SHA512-ELL2` (Suite 0x04) using RFC 9380 Elligator 2 hash-to-curve.
    - `ECVRF-EDWARDS25519-SHA512-TAI` (Suite 0x03) using Try-and-Increment hash-to-curve.
    - `ECVRF-SECP256K1-SHA256-TAI` (Suite 0xFE) and `ECVRF-SECP256K1-SHA256-SSWU` using RFC 6979 deterministic nonce generation.
    - Deterministic proof generation (`prove/3,4`), verification (`verify/4,5`), and VRF hash derivation (`proof_to_hash/2`).
    - 100% verified against official RFC 9381 Appendix B test vectors (Examples 16–21) and QuickCheck properties (`vrf_eqc.erl`).

---

## 10. Post-Quantum Cryptography: ML-KEM (FIPS 203) & Hybrid Key Exchange `[Completed]`

- **Standard**: [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) (Module-Lattice-Based Key-Encapsulation Mechanism Standard).
- **Goal**: Provide quantum-resistant key encapsulation and hybrid key exchange on the BEAM with zero native dependencies.
- **Features `[Completed]`**:
  - Full implementation of all three NIST security parameter sets: `ml_kem_512` (Category 1), `ml_kem_768` (Category 3), and `ml_kem_1024` (Category 5).
  - In-place Number Theoretic Transform (NTT), inverse NTT, and Barrett-reduced modular arithmetic modulo $q = 3329$.
  - Centered Binomial Distribution sampling ($\eta_1, \eta_2 \in \{2, 3\}$) and matrix sampling from SHAKE128/SHAKE256 sponge primitives.
  - Fujisaki-Okamoto transform with implicit rejection: corrupted or tampered ciphertexts return a pseudorandom key $J(z \parallel c)$ preventing chosen-ciphertext timing leaks.
  - Hybrid post-quantum key agreement (`x25519_mlkem768` in `ecu_ecdh`) combining classical X25519 ECDH and ML-KEM-768 into a 256-bit dual-secure shared secret.
  - 100% verified against official NIST ACVP intermediate test vectors and differentially tested against OTP 29 `crypto`.

---

## 11. Post-Quantum Digital Signatures: ML-DSA (FIPS 204) `[Completed]`

- **Standard**: [NIST FIPS 204](https://doi.org/10.6028/NIST.FIPS.204) (Module-Lattice-Based Digital Signature Standard).
- **Goal**: Implement pure-Erlang quantum-resistant digital signatures with zero native dependencies in `src/`.
- **Features `[Completed]`**:
  - Full support for all three NIST security parameter sets: `ml_dsa_44` (NIST Category 2), `ml_dsa_65` (NIST Category 3), and `ml_dsa_87` (NIST Category 5).
  - In-place Number Theoretic Transform (NTT), inverse NTT, and modular arithmetic modulo $q = 8{,}380{,}417$ ($\zeta = 1753$).
  - Power-of-two rounding (`power2round`), high/low bit decomposition (`decompose`), and hint generation/usage (`make_hint`, `use_hint`).
  - Uniform polynomial matrix rejection sampling (`expand_a`), bounded error polynomial sampling (`expand_s`), masking polynomial sampling (`expand_mask`), and challenge polynomial sampling (`sample_in_ball`).
  - Bit packing and unpacking for public keys, secret keys, hints, and signatures.
  - Randomized signing (recommended per FIPS 204 §5.3) and deterministic signing with optional user context strings ($0 \le |C| \le 255$).
  - 100% verified against official NIST ACVP test vectors and bidirectional differential testing with OTP 29 `crypto`.

---

## 12. Stateless Hash-Based Signatures: SLH-DSA (FIPS 205) `[Completed]`

- **Standard**: [NIST FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) (Stateless Hash-Based Digital Signature Standard, based on SPHINCS+).
- **Goal**: Implement pure-Erlang quantum-resistant stateless hash-based digital signatures with zero native dependencies in `src/`.
- **Features `[Completed]`**:
  - Full support for all 12 NIST FIPS 205 parameter sets:
    - SHA-2 family: `slh_dsa_sha2_128s`, `slh_dsa_sha2_128f`, `slh_dsa_sha2_192s`, `slh_dsa_sha2_192f`, `slh_dsa_sha2_256s`, `slh_dsa_sha2_256f`.
    - SHAKE family: `slh_dsa_shake_128s`, `slh_dsa_shake_128f`, `slh_dsa_shake_192s`, `slh_dsa_shake_192f`, `slh_dsa_shake_256s`, `slh_dsa_shake_256f`.
  - Winternitz One-Time Signatures (WOTS+) with checksum chaining and leaf computation.
  - Forest of Random Subsets (FORS) few-time signatures with tree hashing.
  - Hypertree multi-layer XMSS tree traversal and authentication path verification.
  - Address encoding for WOTS+, WOTS+ PK, Tree, FORS Tree, FORS PK, and PRF.
  - Randomized signing (hedged per FIPS 205 §5.3) and deterministic signing with optional user context strings ($0 \le |C| \le 255$).
  - 100% verified against official NIST ACVP intermediate test vectors (Algorithms 16, 17, 19).
  - Bidirectional differential testing against OTP 29 `crypto`.
  - Pure-Erlang Keccak-f[1600] squeeze optimization providing ~2× speedup on SHAKE parameter sets.

---

## 13. Zero-Knowledge Proofs & Pairing-Friendly Curves (BLS12-381 & BN254) `[Completed]`

- **Standard**: Pairing-friendly elliptic curves; [BLS Signatures RFC draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature); Groth16 zk-SNARK verification ([Groth 2016](https://eprint.iacr.org/2016/260)).
- **Goal**: Support pairing-based cryptography, short aggregate signatures, and zero-knowledge proof verification.
- **Features `[Completed]`**:
  - Arithmetic in $\mathbb{G}_1$ (over $\mathbb{F}_q$) and $\mathbb{G}_2$ (over extension field $\mathbb{F}_{q^2}$) on the BLS12-381 curve (`ecu_bls12_381`, `ecu_bls12_381_fp`).
  - Arithmetic in $\mathbb{G}_1$ (over $\mathbb{F}_p$) and $\mathbb{G}_2$ (over extension field $\mathbb{F}_{p^2}$) on the BN254 (alt_bn128) curve (`ecu_bn254`, `ecu_bn254_fp`) matching Ethereum EVM precompiles and Circom/SnarkJS.
  - Optimal Ate pairing $e: \mathbb{G}_1 \times \mathbb{G}_2 \rightarrow \mathbb{G}_T$ over field extension $\mathbb{F}_{p^{12}} / \mathbb{F}_{q^{12}}$ with multi-Miller loop accumulation (`ecu_bls12_381_pairing`, `ecu_bn254_pairing`).
  - BLS signature generation, aggregation, and verification (`ecu_bls12_381_sig`).
  - Groth16 zk-SNARK proof verification (`ecu_groth16`) supporting both BLS12-381 and BN254:
    - Multi-pairing verification equation: $e(A, B) = e(\alpha, \beta) \cdot e(K_{pub}, \gamma) \cdot e(C, \delta)$ evaluated via a single 4-pair Miller loop and final exponentiation.
    - Public input accumulation $K_{pub} = IC_0 + \sum x_i IC_i$ in Jacobian projective coordinates.
    - Randomized multi-proof batch verification (`verify_batch/2,3`) reducing $4N$ pairings to $N + 3$ pairings via 128-bit random weights (~2.5×–2.9× throughput).
    - Support for maps, records, tuples, compressed points, and uncompressed EVM points.
  - Poseidon algebraic hash function over finite fields (`ecu_poseidon`, `ecu_poseidon_constants`):
    - Supports both BLS12-381 scalar field (matching Aeternity / FATE / Sophia `Crypto.poseidon`) and BN254 scalar field (matching Circomlib / Ethereum / Tornado Cash).
    - Optimized unrolled `hash3/2,3` for 2-to-1 binary tree hashing with zero heap allocations in inner loops (~90 µs/hash, >10,800 hashes/sec pure Erlang).
    - Generic Hades permutation `permute/2` and multi-input hashing `hash/1,2` for state widths $t \in [2, 9]$.
    - Big-endian binary codecs `hash_binary/1,2` with strict canonical range validation ($< q$).
    - Cross-validated against Aeternity `aeu_poseidon` and Rust reference oracle (`crates/poseidon_nif`, using `light-poseidon` and native BLS12-381 Hades).

---

## 14. Algorithmic Performance Optimizations (Deferred)

- **GLV Endomorphism Decomposition (secp256k1)**: Decomposing 256-bit scalars into 128-bit halves ($k \cdot P = k_1 \cdot P + k_2 \cdot \phi(P)$) to halve doubling chains.
- **wNAF Variable Scalar Multiplication**: Windowed Non-Adjacent Form ($w=4, 5$) to reduce point additions by 33–50%.
- **BIP-340 Batch Verification**: Batch verification of Taproot signatures using 128-bit random weights.

---

## 15. Packaging & Release Readiness

- **Hex.pm Packaging**: Metadata validation in `src/ec_utils.app.src` for publishing to Hex.pm.
- **Documentation**: Integration with `rebar3 ex_doc` for generating HexDocs.
- **Benchmarking CLI `[Completed]`**: Standalone escript (`bin/bench`) and Makefile targets (`make bench`, `make bench-save`, `make bench-compare`) supporting calibrated execution, statistical percentiles (mean, median, p95), JSON export, Markdown tables, and automated regression detection.

---

## 16. Native Cryptographic Independence (Replacing `crypto`) `[Completed]`

- **Goal**: Enable running `ec_utils` in environments without OpenSSL or OTP `crypto` application, providing a 100% self-contained pure-Erlang cryptographic stack.
- **Features `[Completed]`**:
  - `ecu_entropy`: Native CSPRNG reading from `/dev/urandom` with a pure-Erlang SHAKE-256 system-state sponge fallback, plus constant-time binary XOR (`exor/2`).
  - `ecu_compat`: Unified cryptographic gateway dispatching to OTP `crypto` when available or pure-Erlang fallback for all operations:
    - Hashing: SHA-2 (SHA-224/256/384/512), Keccak-256, SHA-3, and RIPEMD-160.
    - XOF: SHAKE-128 and SHAKE-256.
    - MAC & KDF: HMAC, HKDF, and PBKDF2-HMAC.
    - Modular Arithmetic: Arbitrary-precision pure-Erlang `mod_pow/3`.
    - Randomness: Transparent CSPRNG random byte generation (`strong_rand_bytes/1`).
  - Compile-time zero-dependency mode: `-DECU_NO_CRYPTO` completely strips all references to `crypto` at compilation time.
  - Runtime backend selection: Configurable dynamically via `ecu_compat:set_mode/1` (`default | pure | otp`) or application environment `{ec_utils, crypto_mode, Mode}`.
  - 100% codebase unification: Every module in `src/` routes external cryptographic and entropy calls exclusively through `ecu_compat`.
  - Comprehensive unit testing (`ecu_compat_tests.erl`) cross-verifying pure-Erlang vs OTP implementations across all primitives.

---

## 17. In-Circuit Native Curves: BabyJubjub & Jubjub (Circom & ZoKrates Core) `[Completed]`

- **Standard**: BabyJubjub (twisted Edwards curve over BN254 $\mathbb{F}_r$, Circomlib / EIP-2494) and Jubjub (twisted Edwards curve over BLS12-381 $\mathbb{F}_r$, Zcash ZIP 216 / ZIP 243).
- **Goal**: Provide native support for elliptic curve operations, EdDSA signatures, and Pedersen commitments that execute natively inside zk-SNARK circuits without expensive non-native field emulation.
- **Features `[Completed]`**:
  - `ecu_babyjubjub`: Pure-Erlang implementation of BabyJubjub twisted Edwards arithmetic ($a x^2 + y^2 = 1 + d x^2 y^2$ with $a = 168700, d = 168696$) in projective coordinates over the scalar field of BN254.
  - Complete twisted Edwards group operations (`add/2`, `double/1`, `neg/1`, `mul/2`, `mul_base8/1`).
  - 32-byte point compression (`compress/1`) and decompression (`decompress/1`) with Tonelli-Shanks modular square root, fully compatible with `circomlibjs` and SnarkJS.
  - Subgroup and curve membership verification (`is_on_curve/1`, `is_in_subgroup/1`).
  - Birational map to Montgomery form (`edwards_to_montgomery/1`, `montgomery_to_edwards/1`, `is_on_montgomery/1`) and constant-time $u$-only `montgomery_ladder/2`.
  - Circom-compatible EdDSA signatures with Poseidon algebraic hashing (`keypair/0,1`, `derive_public_key/1`, `sign/2`, `verify/3`), matching `EdDSAPoseidonVerifier.circom`.
  - `ecu_babyjubjub_pedersen`: Circomlib-compatible Pedersen hash and commitments (`hash/1,2`, `hash_compressed/1`, `commit/2,3`, `base/1`, `bases/0`) with 4-bit window chunking and 200-bit segments across 10 canonical base generators.
  - `ecu_jubjub`: Pure-Erlang Jubjub curve arithmetic over the scalar field of BLS12-381 ($a = -1, d = -(10240/10241) \pmod q$) with ZIP 216 canonical point compression/decompression, and Montgomery equivalence/ladder.
  - `ecu_blake512`: Pure-Erlang RFC-compliant BLAKE-512 implementation for Circom private key expansion and deterministic nonce generation.
  - Rust reference test NIFs (`crates/babyjubjub_nif` wrapping `babyjubjub-rs` and `crates/jubjub_nif` wrapping official `jubjub` v0.11) for differential fuzzing and cross-verification.
  - Comprehensive unit tests (`babyjubjub_tests.erl`, `jubjub_tests.erl`, `pedersen_tests.erl`) and QuickCheck properties (`babyjubjub_eqc.erl`).

---

## 18. KZG Polynomial Commitments & EIP-4844 (BLS12-381) `[Completed]`

- **Standard**: [Kate, Zaverucha, Goldberg (2010)](https://www.iacr.org/archive/asiacrypt2010/6477178/6477178.pdf) / [EIP-4844](https://eips.ethereum.org/EIPS/eip-4844) (Proto-Danksharding).
- **Goal**: Enable constant-sized polynomial commitments, opening evaluation proofs, and fast batch verification on BLS12-381.
- **Features `[Completed]`**:
  - `ecu_poly`: Finite field polynomial arithmetic over prime fields:
    - Dense polynomial evaluation using Horner's method (`eval/2,3`) in $O(d)$.
    - Dense arithmetic: addition, subtraction, scalar multiplication, and polynomial convolution.
    - Synthetic division / Ruffini's rule (`divide_by_linear/2,3`) computing $Q(x) = \frac{P(x) - y}{x - z}$ in $O(d)$.
  - `ecu_kzg`: Pure-Erlang Kate-Zaverucha-Goldberg polynomial commitment scheme on BLS12-381:
    - Structured Reference String (SRS / Powers of Tau) setup (`setup/2`) for $\mathbb{G}_1$ and $\mathbb{G}_2$.
    - Linear-time polynomial commitment $C = [P(\tau)]_1 \in \mathbb{G}_1$ (`commit/2`, `commit_compressed/2`) using windowed Straus multi-scalar multiplication (~217 µs for degree 16).
    - Evaluation proof creation $\pi = [Q(\tau)]_1$ (`create_proof/3`, `create_proof_compressed/3`) showing $P(z) = y$.
    - Proof verification (`verify/5`, `verify_compressed/5`) via a single 2-pair Miller loop and final exponentiation: $e(C - [y]_1, [1]_2) = e(\pi, [\tau]_2 - [z]_2)$.
    - Randomized batch verification (`verify_batch/2`) combining $N$ evaluation proofs into a single 2-pairing check using 128-bit random weights (~8.9 ms/proof for 4 proofs).
    - Ethereum EIP-4844 Point Evaluation Precompile interface (`point_evaluation/2`) matching standard 192-byte consensus format and versioned hash verification.
  - Rust reference test oracle (`crates/bls12_381_nif`) wrapping Supranational `blst` for differential fuzzing and cross-verification.
  - Comprehensive unit tests (`kzg_tests.erl`) and QuickCheck properties (`kzg_eqc.erl`).

---

## 19. Circom & ZoKrates Circuit / Witness Tooling `[Completed]`

- **Standard**: Circom 2 R1CS binary format (version 1) and binary witness (`.wtns`, version 2) format.
- **Goal**: Bridge BEAM applications directly with Circom and ZoKrates artifacts without external Node.js or Rust runtimes.
- **Features**:
  - `ecu_circom`: Pure-Erlang parser and serializer for Circom 2 `.r1cs` binary files (`parse_r1cs/1`, `serialize_r1cs/1`).
  - Constraint satisfaction validator (`check_constraints/2`, `is_satisfied/2`): verifies whether witness vector $W$ satisfies $(A \cdot W) \times (B \cdot W) \equiv (C \cdot W) \pmod q$ with fast $O(1)$ wire lookup.
  - Binary parser and serializer for Circom `.wtns` witness files (`parse_wtns/1`, `serialize_wtns/1,2,3`).
  - Public input formatter (`extract_public_inputs/2`, `extract_public_inputs_map/2`) bridging witness signals directly to `ecu_groth16:verify/3,4`.
  - Rust reference test oracle (`crates/circom_nif`) wrapping official `r1cs-file` and `wtns-file` crates for differential fuzzing and cross-verification.
  - Comprehensive EUnit tests (`circom_tests.erl`), QuickCheck properties (`circom_eqc.erl`), and benchmarks (`bench/ecu_bench_suites.erl`).

---

## 20. Universal zk-SNARKs: PLONK Verifier (BN254 & BLS12-381) `[Completed]`

- **Standard**: [PLONK](https://eprint.iacr.org/2019/953) (Permutations over Lagrange-bases for Oecumenical Non-interactive arguments of Knowledge).
- **Goal**: Support universal (non-circuit-specific) SNARK verification on the BEAM.
- **Features `[Completed]`**:
  - `ecu_plonk`: Pure-Erlang PLONK verifier supporting both BN254 / alt_bn128 (Ethereum EVM / SnarkJS) and BLS12-381 curves (`verify/3,4`).
  - Parsers for `#plonk_vk{}`, `#plonk_proof{}`, JSON maps, and binaries (`parse_vk/1,2`, `parse_proof/1,2`, `parse_public_inputs/1,2`).
  - Strict subgroup validation and on-curve checks for all G1 commitments and G2 SRS trapdoor key $X_2$.
  - Fiat-Shamir transcript generation with Keccak-256 matching SnarkJS.
  - Lagrange polynomial evaluations, public input combination, and linearization scalar $r_0$.
  - Linearized commitment $D$ and combined commitments $F$ and $E$.
  - Batched multi-point KZG evaluation proof via single 2-pairing check: $e(-A_1, X_2) \cdot e(B_1, G_{2, gen}) == 1$.
  - Rust reference test oracle (`crates/plonk_nif` & `test/ecu_plonk_nif.erl`) wrapping Arkworks `ark-bn254` for differential fuzzing and cross-verification.
  - Comprehensive EUnit tests (`plonk_tests.erl`), QuickCheck property tests (`plonk_eqc.erl`), and benchmarks (`bench/ecu_bench_suites.erl`).

---

## 21. BIP-352: Silent Payments (secp256k1) `[Completed]`

- **Standard**: [BIP-352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki) (Silent Payments).
- **Goal**: Implement private, reusable Bitcoin stealth addresses with zero on-chain linkability.
- **Features `[Completed]`**:
  - `ecu_silent_payments`: Pure-Erlang BIP-352 implementation:
    - Bech32m Silent Payment address encoding/decoding (`sp1...`, `tsp1...`, `sprt1...`).
    - Label tweak and labeled address derivation (`create_label_scalar/2`, `create_label/3`, `create_labeled_address/4`).
    - Input key aggregation with Taproot odd-$y$ parity handling (`aggregate_input_private_keys/1`, `aggregate_input_pubkeys/1`, `input_hash/2`).
    - Sender output derivation (`create_outputs/3`) and receiver scanning with tweak recovery (`scan_outputs/6`, `derive_spend_key/2`).
  - Rust reference test oracle (`crates/silent_payments_nif` & `test/ecu_silent_payments_nif.erl`) wrapping `silentpayments` for differential fuzzing and benchmarking.
  - Comprehensive EUnit tests (`silent_payments_tests.erl`), QuickCheck properties (`silent_payments_eqc.erl`), and benchmarks (`bench/ecu_bench_suites.erl`).

---

## 22. Post-Quantum Hybrid Handshake: PQXDH (Signal) `[Completed]`

- **Standard**: [Signal PQXDH Specification](https://signal.org/docs/specifications/pqxdh/) (Post-Quantum Extended Diffie-Hellman) & [XEdDSA](https://signal.org/docs/specifications/xeddsa/).
- **Goal**: Quantum-resistant asynchronous authenticated key agreement combining classical X25519 ECDH and ML-KEM (`ml_kem_1024` and `ml_kem_768`).
- **Features `[Completed]`**:
  - `ecu_pqxdh`: Pure-Erlang Signal PQXDH implementation:
    - XEdDSA Curve25519 prekey signing and verification (`xeddsa_sign/2,3`, `xeddsa_verify/3`).
    - Signed prekey bundle construction and verification (`create_bundle/4,5`, `verify_bundle/1`).
    - Four-part X25519 DH + ML-KEM encapsulation/decapsulation + HKDF-SHA512 key derivation (`initiate/2,3`, `respond/2,3`) with contributory ECDH checks.
  - Rust reference test oracle (`crates/pqxdh_nif` & `test/ecu_pqxdh_nif.erl`) wrapping `xeddsa`, `x25519-dalek`, `ml-kem`, and `hkdf` for differential fuzzing and benchmarking.
  - Comprehensive EUnit tests (`pqxdh_tests.erl`), QuickCheck properties (`pqxdh_eqc.erl`), and benchmarks (`bench/ecu_bench_suites.erl`).

---

## 23. Schnorr Adaptor Signatures (Scriptless Scripts) `[Completed]`

- **Standard**: Scriptless Scripts / BIP-340 Schnorr Adaptor Signatures.
- **Goal**: Enable conditional atomic transactions and cross-chain swaps without on-chain smart contract complexity.
- **Features `[Completed]`**:
  - `ecu_adaptor`: Pure-Erlang BIP-340 Schnorr adaptor signatures:
    - Encryption key derivation (`encryption_key/1`) and 65-byte pre-signature serialization (`encode_pre_sig/1`, `decode_pre_sig/1`).
    - Pre-signature generation with point encryption $Y = y \cdot G$ (`pre_sign/3,4`).
    - Adaptor verification without knowledge of witness secret $y$ (`pre_verify/4`).
    - Adaptor completion into valid 64-byte BIP-340 signature (`adapt/2`) and witness extraction upon broadcast (`extract/3`).
  - Rust reference test oracle (`crates/adaptor_nif` & `test/ecu_adaptor_nif.erl`) wrapping `schnorr_fun` for differential fuzzing and benchmarking.
  - Comprehensive EUnit tests (`adaptor_tests.erl`), QuickCheck properties (`adaptor_eqc.erl`), and benchmarks (`bench/ecu_bench_suites.erl`).

---

## 24. Ristretto255 & VOPRF / OPAQUE (RFC 9496 / RFC 9497)

- **Standard**: [RFC 9496](https://datatracker.ietf.org/doc/html/rfc9496) (ristretto255), [RFC 9497](https://datatracker.ietf.org/doc/html/rfc9497) (OPRF/VOPRF), & [OPAQUE](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-opaque) (Asymmetric PAKE).
- **Goal**: Provide a prime-order, cofactor-free Curve25519 group abstraction and modern oblivious PRF / password-authenticated key exchange primitives.
- **Features**:
  - `ecu_ristretto255`: Canonical ristretto255 group encoding, decoding, and Elligator-style hash-to-group (RFC 9496) `[Completed]`.
  - Verifiable Oblivious Pseudorandom Functions (OPRF / VOPRF) for privacy-preserving tokens.
  - OPAQUE asymmetric PAKE registration and login handshake without exposing plaintext passwords to the server.

---

## 25. Bulletproofs Range Proofs (Transparent ZK)

- **Standard**: [Bünz et al. (2018)](https://eprint.iacr.org/2017/1066) Bulletproofs & Inner-Product Arguments (IPA).
- **Goal**: Enable compact, logarithmic-size zero-knowledge range proofs without a trusted setup.
- **Features**:
  - Pedersen vector commitments and Inner-Product Argument (IPA) folding over `secp256k1` (or `ristretto255`).
  - Single and aggregated 64-bit range proofs ($v \in [0, 2^{64})$) with Fiat-Shamir transcripts and fast multi-scalar verification.

---

## 26. FRI / STARK Core Primitives (BabyBear $p = 2^{31} - 2^{27} + 1$)

- **Standard**: BabyBear prime field & Fast Reed-Solomon Interactive Oracle Proofs of Proximity (FRI).
- **Goal**: Leverage BEAM 60-bit `smallint`s for fast, transparent, post-quantum STARK polynomial commitment primitives.
- **Features**:
  - BabyBear ($\mathbb{F}_p$ and $\mathbb{F}_{p^4}$ extension) field arithmetic fitting natively in BEAM `smallint`s without bignum allocation.
  - Radix-2 NTT/iNTT, Merkle tree vector commitments, and FRI folding/query verification.

---

## 27. Noise Protocol & Post-Quantum Hybrid Noise (`enoise` Integration)

- **Standard**: [Noise Protocol Framework](https://noiseprotocol.org/noise.html) (`Noise_XX`, `Noise_IK`) & PQNoise extensions.
- **Goal**: Provide pure-Erlang cryptographic handshake patterns and explore joint integration with [`aeternity/enoise`](https://github.com/aeternity/enoise) (e.g., `ec_utils` crypto backend / post-quantum hybrid X25519 + ML-KEM handshake patterns).
- **Features**:
  - Stateful Noise `CipherState` / `SymmetricState` / `HandshakeState` (`X25519`, `X448`, `HKDF`, `BLAKE2b`/`SHA-256`).
  - Optional post-quantum hybrid KEM handshake patterns using `ecu_ml_kem` alongside `enoise` transport framing.

---

## 28. `age` v1 File Encryption (`age-encryption.org/v1`) `[Completed]`

- **Standard**: [age-encryption.org/v1](https://age-encryption.org/v1) & [RFC 8439](https://datatracker.ietf.org/doc/html/rfc8439) (ChaCha20-Poly1305).
- **Goal**: Provide a clean, pure-Erlang hybrid encryption envelope compatible with `age` / `rage` tooling.
- **Features `[Completed]`**:
  - `ecu_chacha20_poly1305` & `ecu_compat` AEAD dispatch: Pure-Erlang RFC 8439 ChaCha20-Poly1305 with transparent OTP `crypto` / `-DECU_NO_CRYPTO` mode support.
  - `ecu_age`: Bech32 `age1...` / `AGE-SECRET-KEY-1...` (X25519) and `age1pq1...` / `AGE-SECRET-KEY-PQ-1...` (`mlkem768x25519`, X-Wing KEM + RFC 9180 HPKE Base Mode) keys and file-key wrapping stanzas, HMAC-SHA256 header authentication, and 64 KiB chunked STREAM encryption/decryption.
  - Rust reference test oracle (`crates/age_nif` & `test/ecu_age_nif.erl`) wrapping `age` (`0.13.0`) for bidirectional interoperability fuzzing and benchmarking.
  - Comprehensive EUnit tests (`age_tests.erl`), QuickCheck properties (`age_eqc.erl`), and benchmarks (`bench/ecu_bench_suites.erl`).

---

## 29. NIST P-256 (`secp256r1`), P-384 (`secp384r1`) & RFC 10042 Hybrid KEX `[Completed]`

- **Standard**: SEC 2 / FIPS 186-5 (`secp256r1`, `secp384r1`) & [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042) (Post-Quantum Hybrid Key Exchange for SSH).
- **Goal**: Provide pure-Erlang NIST prime curves (`P-256`, `P-384`) with SEC1 compressed/uncompressed encoding and RFC 10042 post-quantum hybrid KEX parity with OTP 29.2.
- **Features**:
  - `ecu_p256` & `ecu_p384`: Jacobian coordinates ($a = -3$), `scalar_mul/2`, `scalar_mul_base/1`, SEC1 compressed/uncompressed encode & decode, strict on-curve / range / infinity validation.
  - `ecu_ecdh`: `p256` / `secp256r1` and `p384` / `secp384r1` ECDH keygen and shared secret computation.
  - `ecu_rfc10042`: `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, and `mlkem768x25519-sha256` hybrid KEX.

---

## 30. FIPS 203 Final Default & `ecu_compat` PQ Wiring `[Completed]`

- **Goal**: Switch `ecu_ml_kem:keypair/1` to FIPS 203 Final (`G(d || k)`), and wire `ecu_ml_kem`, `ecu_ml_dsa`, and `ecu_slh_dsa` through `ecu_compat` (preserving `-DECU_NO_CRYPTO` pure-Erlang fallback).

---

## 31. Pure-Erlang AES-GCM (`ecu_aes_gcm`) `[Completed]`

- **Standard**: NIST SP 800-38D (AES-128/256-GCM).
- **Goal**: Add pure-Erlang AES-GCM with `ecu_compat` AEAD dispatch and OTP `crypto` differential verification.

---

## 32. Full ML-DSA ACVP KAT Verification `[Completed]`

- **Goal**: Upgrade `test/ml_dsa_tests.erl` ACVP KeyGen tests to assert full `PK`/`SK` KAT vectors (not only the 32-byte `Rho` prefix) across OTP 28, OTP 29, and `-DECU_NO_CRYPTO`.


