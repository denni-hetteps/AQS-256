<div align="center">
  <img src="aqs-logo.png" alt="AQS Logo" width="240" />
  <h1>Asymmetric Quantum Security (AQS-2.1)</h1>
  <p><strong>Hybrid Post-Quantum Streaming Authenticated Encryption Protocol & Hermione-512 (v2)</strong></p>

  ![Version](https://img.shields.io/badge/version-2.1-blue.svg)
  ![Security](https://img.shields.io/badge/security-Post--Quantum%20Hybrid-38bdf8.svg)
  ![Language](https://img.shields.io/badge/rust-core-orange.svg)
  ![Platform](https://img.shields.io/badge/kotlin-android-7F52FF.svg)
  ![License](https://img.shields.io/badge/license-MIT-green.svg)
</div>

---

## Overview

**Asymmetric Quantum Security (AQS-2.1)** is a hybrid post-quantum streaming authenticated encryption protocol built on the **KEM / KDF / AEAD** paradigm. Inspired by the **RFC 9180 (HPKE)** architecture, AQS-2.1 combines NIST-standardized post-quantum lattice cryptography with classical elliptic curves and algebraic diversity.

Following **Kerckhoffs's principle**, all algorithms and system parameters are open, while security relies on hard mathematical problems: **Module-LWE**, **ECDLP**, the **Keccak** sponge construction, and non-linear arithmetic in a prime finite field $\mathbb{F}_p$.

---

## Protocol Architecture

| Protocol Layer | Cryptographic Primitives | Mathematical Foundation & Role |
| :--- | :--- | :--- |
| **Key Encapsulation (Hybrid KEM)** | `ML-KEM-768` + `X25519` | Module-LWE algebraic lattices (NIST Level 3) paired with Curve25519 to establish a 64-byte shared secret (`IKM`) [0.1.2, 0.1.3]. |
| **Key Derivation (Hybrid KDF)** | `HKDF-SHA3-512` $\oplus$ `Hermione-512 (v2)` | Parallel XOR combiner pairing a Keccak boolean sponge with a number-theoretic hash in $\mathbb{F}_p$ and an ARX layer. |
| **Stream Encryption (AEAD)** | `XChaCha20-Poly1305` | 20-round ARX stream cipher utilizing a 192-bit nonce and a 128-bit Poly1305 authentication tag. |
| **Authentication (Hybrid Sign)** | `ML-DSA-65` + `Ed25519` | Lattice-based post-quantum signature combined with a classical EdDSA signature to authenticate the handshake phase. |

---

## Hermione-512 (v2) Hash Function

**Hermione-512 (v2)** is a 512-bit cryptographic hash function operating in parallel with `SHA3-512` inside the Hybrid KDF to guarantee algebraic diversity.

### Algebraic Base & Constants
* **Field Modulus:** A fixed 512-bit safe prime $p = 2q + 1$, where $q$ is also prime. Operations are performed in $\mathbb{F}_p$, eliminating zero divisors and short cycles.
* **Nothing-Up-My-Sleeve Constants:** Four non-zero 512-bit field elements $A, B, C_1, C_2 \in \mathbb{F}_p$ derived from the fractional parts of $\pi, e, \sqrt{2}, \sqrt{3}$, alongside a 512-bit initialization vector `IV`.

### Compression Function $H(X)$
Each 512-bit input block $X \pmod p$ passes through four sequential stages:

1. **Affine Shift:** $X_1 = (A \cdot X + B) \bmod p$ *(if $X_1 = 0$, substitute $C_1$)* — prevents trivial fixed points ($0, 1, p - 1$).
2. **Odd Self-Exponentiation:** $X_2 = X_1^{2X_1 + 1} \bmod p$ — the odd exponent ensures a bijective mapping across the entire field $\mathbb{F}_p$ without quadratic residue degeneration.
3. **Homomorphism Destruction:** $X_3 = (X_2 + C_2) \bmod p$ — breaks multiplicative group homomorphism.
4. **ARX Mixing (4 rounds):** Over eight 64-bit words $w_0 \dots w_7$ of $X_3$:
   $$w_i = (w_i \boxplus w_{(i+1) \bmod 8}) \lll r_i$$
   $$w_{(i+1) \bmod 8} = w_{(i+1) \bmod 8} \oplus w_i$$
   Transfers state into an incompatible algebraic ring ($\mathbb{Z}_{2^{64}}$ addition, bit rotation, and XOR) to resist quantum Fourier transform attacks (Shor's algorithm).

### Arbitrary-Length Hashing
Input messages are padded (`1` bit, zero bits, and 64-bit message length) to a multiple of 512 bits into blocks $M_1 \dots M_k$ and compressed via the **Davies–Meyer** construction starting at $S_0 = \text{IV}$:
$$S_i = H(S_{i-1} \oplus M_i) \oplus S_{i-1}, \quad \text{Output} = S_k \text{ (512 bits)}$$

---

## Protocol Lifecycle

### 1. Configuration Identifier (`Suite_ID`)
To prevent downgrade attacks, both peers bind all cryptographic operations to a 10-byte session identifier:
```text
Suite_ID = "AQS2" (4B) || KEM_ID (2B) || KDF_ID (2B) || AEAD_ID (1B) || SIG_ID (1B)
```

### 2. Phase 1: Handshake (Sender)
1. **Hybrid KEM:** Encapsulate against the recipient's static public keys (`PK_mlkem`, `PK_x25519`):
   * `(CT_mlkem, SS_mlkem) = ML-KEM-768.Encaps(PK_mlkem)`
   * `SS_x25519 = X25519(eph_SK, PK_x25519)`
   * `IKM = SS_mlkem || SS_x25519` (64 bytes)
2. **Hybrid KDF:** Derive the 64-byte `Master_Seed` and expand session keys:
   ```text
   Master_Seed = HKDF-Extract_SHA3-512(Suite_ID, IKM) ⊕ Hermione-512_v2(IKM || Suite_ID || Context_ID)
   Key_Enc (32B)    = HKDF-Expand(Master_Seed, Suite_ID || "AQS2.1_ENC_KEY", 32)
   Key_Auth (32B)   = HKDF-Expand(Master_Seed, Suite_ID || "AQS2.1_AUTH_KEY", 32)
   Base_Nonce (24B) = HKDF-Expand(Master_Seed, Suite_ID || "AQS2.1_BASE_NONCE", 24)
   ```
3. **Hybrid Handshake Signature:** Construct `Header_HS = Suite_ID || Context_ID || CT_mlkem || eph_PK || Sender_PK_ID` (binding `Sender_PK_ID` prevents re-signing attacks) and sign with both `Ed25519` and `ML-DSA-65`.

### 3. Phase 2: Streaming Data Frames
Data is split into frames indexed by an unsigned 64-bit sequence number `Seq_Num` starting at `0`:
```text
Packet_Nonce (24B) = Base_Nonce ⊕ (0x00000000000000000000000000000000 || Seq_Num_BE)
AAD_Frame          = Suite_ID || Context_ID || Seq_Num_BE
(Ciphertext, Tag)  = XChaCha20-Poly1305.Encrypt(Key_Enc, Packet_Nonce, Plaintext, AAD_Frame)
```
* **Wire Format:** `Seq_Num_BE (8B) || Ciphertext || Tag (16B)`.
* **Low Overhead:** Neither the 24-byte nonce nor the 3309-byte `ML-DSA-65` signature needs to be transmitted inside data frames. Sessions close or trigger rekeying at `Seq_Num = 2^64 - 1`.

### 4. Phase 3: Verification & Decryption (Receiver)
1. **DoS Pre-Filtering:** Validate `Suite_ID` and `Context_ID` before running cryptographic operations.
2. **Signature Verification:** Verify both `Ed25519` and `ML-DSA-65` signatures over `Header_HS` *prior* to expensive KEM decapsulation.
3. **Decapsulation & Key Derivation:** Recover `SS_mlkem` and `SS_x25519`, then compute `Master_Seed`, `Key_Enc`, `Key_Auth`, and `Base_Nonce`.
4. **Stream Decryption:** Enforce an Anti-Replay Window on `Seq_Num`, reconstruct `Packet_Nonce` locally, and authenticate/decrypt via `XChaCha20-Poly1305.Decrypt`.

---

## Implementation Security Requirements

* **Constant-Time Execution:** Modular exponentiation in `Hermione-512 (v2)` and secret-dependent operations in `ML-KEM-768` must be implemented using the **Montgomery ladder** without secret-dependent branches or memory accesses to mitigate timing and cache side-channel attacks.
* **Memory Zeroization:** Ephemeral secrets (`SS_mlkem`, `SS_x25519`, `IKM`, `Master_Seed`, and intermediate `Hermione-512` states) must be explicitly wiped from RAM immediately after key derivation (e.g., via `ZeroizeOnDrop` in Rust).

---

## Disclaimer

> **Experimental Cryptography Notice:** AQS-2.1 and Hermione-512 (v2) are experimental cryptographic designs created for research and educational purposes. While built around NIST-standardized primitives (`ML-KEM-768`, `ML-DSA-65`), custom hash constructions have not undergone formal third-party cryptanalysis. Do not use in production systems without an independent security audit.
