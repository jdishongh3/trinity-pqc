# `trinity-pqc` — Complete NIST Post-Quantum Cryptography Trinity, Native PQ-PKI & Live `PQ-TLS 1.3` Wire Engine

[![CI](https://github.com/jdishongh3/trinity-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/trinity-pqc/actions/workflows/ci.yml)
[![C++20](https://img.shields.io/badge/C%2B%2B20-100%25%20Pure%20Zero--Dep-00599C?logo=cplusplus&logoColor=white)](./Makefile)
[![NIST PQC Trinity](https://img.shields.io/badge/NIST-FIPS%20202%20%7C%20203%20%7C%20204%20%7C%20205-10b981)](./include/trinity/)
[![OpenSSL 3.6.5 Interop](https://img.shields.io/badge/OpenSSL%203.6.5-4%2F4%20Bilateral%20LIVE-38bdf8)](https://jdishongh3.github.io/trinity-pqc/report.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**Live Real-Crypto Browser Studio (FIPS 203/204 + Downloadable PQ X.509v3 PEMs):** [https://jdishongh3.github.io/trinity-pqc/lab.html](https://jdishongh3.github.io/trinity-pqc/lab.html)  
**Executive 16-Attack Chaos, OpenSSL 3.6.5 & Dudect Report:** [https://jdishongh3.github.io/trinity-pqc/report.html](https://jdishongh3.github.io/trinity-pqc/report.html)  
**Project Site:** [https://jdishongh3.github.io/trinity-pqc/](https://jdishongh3.github.io/trinity-pqc/)

---

## Why `trinity-pqc` Exists

NIST finalized **three distinct Post-Quantum Cryptography standards** in August 2024 precisely because enterprise infrastructure cannot rely on a single mathematical assumption or a single primitive:
1. **FIPS 203 (`ML-KEM-768`)** for lattice-based key encapsulation,
2. **FIPS 204 (`ML-DSA-65`)** for fast, compact lattice-based operational signatures (leaf certificates & handshake transcript authentication), and
3. **FIPS 205 (`SLH-DSA-SHAKE-128f`)** for conservative, stateless, hash-only signatures (long-lived Root Certificate Authorities immune even to hypothetical future lattice breaks).

**`trinity-pqc`** implements **all three NIST PQC standards + FIPS 202 Keccak + RFC 7748 `X25519` + RFC 8439 `ChaCha20-Poly1305` + native ASN.1 DER PQ X.509v3 PKI + a real POSIX TCP loopback `PQ-TLS 1.3` mutual-auth wire transport + hardware `rdtscp` Dudect constant-time verification** from scratch in **100% pure Modern C++20** (`419 KB` stripped ELF, **zero external crypto libraries linked**).

Every cryptographic primitive and emitted X.509v3 certificate chain is verified **bilaterally against live OpenSSL 3.6.5**:

```text
OpenSSL PQC Supported: true
Summary: OpenSSL 3.6.5 29 Sep 2026 | ML-KEM-768=OK ML-DSA-65=OK SLH-DSA-128f=OK X.509v3=OK

$ ./trinity-pqc mint-pki --out /tmp/pki
$ openssl verify -CAfile /tmp/pki/trinity_root_slhdsa128f.pem /tmp/pki/trinity_leaf_mldsa65.pem
/tmp/pki/trinity_leaf_mldsa65.pem: OK
        Signature Algorithm: SLH-DSA-SHAKE-128f
        Issuer: O=Trinity-PQC PKI, CN=Trinity-PQ Root CA
        Subject: O=Trinity-PQC PKI, CN=server.trinity-pq.local
            Public Key Algorithm: ML-DSA-65
                CA:FALSE
                DNS:server.trinity-pq.local
```

---

## Architecture: Clean-Room Zero-Dependency Stack

```text
  ┌──────────────────────────────────────────────────────────────────────────────────┐
  │  Layer 1: FIPS 202 Keccak-f[1600] (include/trinity/keccak.hpp)                   │
  │    • SHA3-256, SHA3-512, streaming SHAKE128 & SHAKE256 + volatile secure_zero    │
  ├──────────────────────────────────────────────────────────────────────────────────┤
  │  Layer 2: The Complete NIST Post-Quantum Cryptography Trinity                    │
  │    • FIPS 203 ML-KEM-768   (mlkem768.hpp)   — Z_3329 NTT, §7.2 check, CT FO CCA2 │
  │    • FIPS 204 ML-DSA-65    (mldsa65.hpp)    — Z_8380417 NTT, Decompose/Hints     │
  │    • FIPS 205 SLH-DSA-128f (slhdsa128f.hpp) — 33 FORS + 22-layer Hypertree       │
  ├──────────────────────────────────────────────────────────────────────────────────┤
  │  Layer 3: Classical Hybrid & AEAD Wire Crypto (Zero External Libraries)          │
  │    • RFC 7748 X25519 + IETF X25519MLKEM768 hybrid KEX (x25519.hpp)               │
  │    • RFC 8439 ChaCha20-Poly1305 AEAD (aead.hpp)                                  │
  ├──────────────────────────────────────────────────────────────────────────────────┤
  │  Layer 4: Native ASN.1 DER PQ X.509v3 PKI & Live TCP PQ-TLS 1.3 Transport        │
  │    • SLH-DSA-SHAKE-128f Root CA -> ML-DSA-65 Leaf Certs (x509_pq.hpp)            │
  │    • Live POSIX TCP loopback mTLS + active wire attacks (pqtls.hpp)              │
  ├──────────────────────────────────────────────────────────────────────────────────┤
  │  Layer 5: Hardware rdtscp Dudect Side-Channel Auditor & 16-Attack Chaos Suite    │
  │    • Welch's t-test on ML-KEM-768 FO & X25519 (dudect.hpp, chaos.hpp)            │
  └──────────────────────────────────────────────────────────────────────────────────┘
```

---

## Measured Benchmarks & Hardware Side-Channel Proofs

Measured on Linux `x86_64` (`g++ 16.2 -std=c++20 -O3`, zero external crypto libs, GCC 16 & Clang 21 **ASan + UBSan clean**):

| Operation / Proof | Measured Result | Notes |
| :--- | :--- | :--- |
| **OpenSSL 3.6.5 Live Interop** | **4 / 4 Bilateral LIVE** | `ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHAKE-128f`, and `openssl verify` PQ X.509v3 chain |
| **ML-KEM-768 KeyGen (FIPS 203)** | **`72.4 µs/op` (`13,813 ops/s`)** | `1,184 B` EK / `2,400 B` DK |
| **ML-KEM-768 Encaps + Decaps** | **`159.4 µs/op` (`6,274 ops/s`)** | Full re-encryption + branchless `ct_cmov` FO implicit rejection |
| **ML-DSA-65 KeyGen (FIPS 204)** | **`296.8 µs/op` (`3,369 ops/s`)** | `1,952 B` PK / `4,032 B` SK |
| **ML-DSA-65 Sign + Verify** | **`1.01 ms/op` (`986 ops/s`)** | `3,309 B` signature, rejection sampling + §7.2 canonical hint checks |
| **X25519MLKEM768 Hybrid KEX** | **`1.59 ms/op` (`631 ops/s`)** | Combined `X25519` + `ML-KEM-768` (`1,216 B` client / `1,120 B` server share) |
| **SLH-DSA-128f Verify (FIPS 205)** | **`6.11 ms/op` (`164 ops/s`)** | Stateless 33 FORS trees + 22-layer WOTS+/XMSS Hypertree |
| **SLH-DSA-128f Sign (FIPS 205)** | **`116.7 ms/op` (`8.6 ops/s`)** | `17,088 B` offline Root CA signature (zero lattice assumptions) |
| **Live TCP PQ-TLS 1.3 mTLS** | **`74.3 ms/op` (`13.5 ops/s`)** | Full loopback TCP handshake + 2× SLH-DSA X.509 verifications + 2× ML-DSA sigs + AEAD |
| **`rdtscp` Dudect `ML-KEM-768` FO** | **Welch `\|t\| = 2.15 < 4.5`** | Authentic vs. 1-bit tampered CT (`n=1,140/class`: `317,254` vs `319,079` cyc) |
| **`rdtscp` Dudect `X25519` Ladder** | **Welch `\|t\| = 2.01 < 4.5`** | Fixed low-Hamming vs. random scalar (`n=855/class`) |
| **Stripped Native ELF Binary** | **`419 KB`** | `ldd` links only `libstdc++`, `libm`, `libgcc_s`, `libc` |

---

## 16-Attack Verification Matrix (`16/16 VERIFIED`)

| ID | Verification / Attack | Standard | Verified Outcome |
| :--- | :--- | :--- | :--- |
| `TR-01` | FIPS 202 Keccak-f[1600] Official Vectors | `FIPS-202` | `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` 4/4 bit-exact |
| `TR-02` | FIPS 203 `ML-KEM-768` Bilateral OpenSSL Interop | `FIPS-203` | Exact 32B shared secret both directions vs OpenSSL 3.6.5 |
| `TR-03` | `ML-KEM-768` CCA2 FO Rejection & §7.2 Modulus Guard | `FIPS-203` | Bit-exact `J(z\|\|ct')` on 1-bit flip; rejects `coeff=4095 >= 3329` |
| `TR-04` | FIPS 204 `ML-DSA-65` Bilateral OpenSSL Interop | `FIPS-204` | Bilateral `pkeyutl -sign/-verify` match vs OpenSSL 3.6.5 |
| `TR-05` | `ML-DSA-65` Norm Overflow, §7.2 Hint & Context Guard | `FIPS-204` | Rejects `\|\|z\|\| >= γ1-β`, non-zero unused hint tail & context swaps |
| `TR-06` | FIPS 205 `SLH-DSA-SHAKE-128f` Bilateral OpenSSL Interop | `FIPS-205` | Bilateral `pkeyutl -sign/-verify` (`17,088 B` sig) vs OpenSSL 3.6.5 |
| `TR-07` | `SLH-DSA-128f` FORS, Hypertree & Context Tamper Guard | `FIPS-205` | Rejects FORS leaf flip, Layer-21 Hypertree flip & context swap |
| `TR-08` | `X25519` + `ChaCha20-Poly1305` + `X25519MLKEM768` | `HYBRID-AEAD` | RFC 7748/8439 vectors exact; flipping either hybrid slice breaks secret |
| `TR-09` | PQ X.509v3 Cert Chain Live `openssl verify` Proof | `PQ-PKI` | Clean-room `SLH-DSA-128f` Root → `ML-DSA-65` Leaf validated `OK` |
| `TR-10` | PQ X.509v3 TBS Tamper, Expiry & `CA:FALSE` Escalation | `PQ-PKI` | Blocks TBS 1-bit flip, expired window & leaf-as-CA impersonation |
| `TR-11` | Live TCP Loopback `PQ-TLS 1.3` Mutual-Auth Tunnel | `PQ-TLS-1.3` | Bidirectional mTLS over real POSIX TCP sockets verified |
| `TR-12` | Live TCP `PQ-TLS 1.3` Classical Downgrade Block | `PQ-TLS-1.3` | Legacy RSA-AES128-CBC (`0x002F`) ClientHello terminated immediately |
| `TR-13` | Live TCP `PQ-TLS 1.3` Active MITM Share & Forged Sig | `PQ-TLS-1.3` | Active TCP CT bit-flip & forged `ML-DSA-65` CertificateVerify blocked |
| `TR-14` | Live TCP `PQ-TLS 1.3` AEAD Tamper & Anti-Replay | `PQ-TLS-1.3` | Poly1305 tag flip & duplicate `seq=0` wire replay both rejected |
| `TR-15` | Hardware `rdtscp` Dudect: `ML-KEM-768` FO Constant-Time | `SIDE-CHANNEL` | Welch `\|t\| = 2.15 < 4.5` (no timing side-channel leak) |
| `TR-16` | Hardware `rdtscp` Dudect: `X25519` Constant-Time Ladder | `SIDE-CHANNEL` | Welch `\|t\| = 2.01 < 4.5` (no scalar-dependent timing leak) |

---

## Quickstart

```bash
git clone https://github.com/jdishongh3/trinity-pqc.git
cd trinity-pqc

# Build + Release tests + ASan/UBSan + 16-attack chaos suite + benchmarks
make check

# Run live 4-way bilateral OpenSSL 3.6.5 interop (ML-KEM-768, ML-DSA-65, SLH-DSA-128f, X.509v3)
./trinity-pqc openssl-interop

# Mint real SLH-DSA-SHAKE-128f Root CA & ML-DSA-65 Leaf PEM certificates and verify with OpenSSL
./trinity-pqc mint-pki --out /tmp/trinity_pki
openssl verify -CAfile /tmp/trinity_pki/trinity_root_slhdsa128f.pem /tmp/trinity_pki/trinity_leaf_mldsa65.pem

# Run hardware rdtscp Dudect constant-time tests
./trinity-pqc dudect
```

---

## Position in the 16-Layer Vertical Security Architecture

`trinity-pqc` serves as **Layer 15 (Complete NIST Post-Quantum Cryptography Trinity, PQ-PKI & PQ-TLS 1.3)** at the top of Jacob William Dishongh's open-source vertical security stack:

| Layer | Repository | Language | Focus |
| :--- | :--- | :--- | :--- |
| Layer 0 | [`sigil-asm`](https://github.com/jdishongh3/sigil-asm) | 100% x86-64 ASM | Zero-libc constant-time ChaCha20-Poly1305, SHA-256, `rdtsc` Dudect |
| Layer 1 | [`anvil-asm`](https://github.com/jdishongh3/anvil-asm) | 100% x86-64 ASM | Native W^X JIT sandbox with `SYS_getrandom` constant blinding & seccomp-BPF |
| Layer 2 | [`razor-asm`](https://github.com/jdishongh3/razor-asm) | 100% x86-64 ASM | ELF64 hardening auditor, AVX2 SIMD scanner & `ptrace` syscall firewall |
| Layer 3 | [`agentcage`](https://github.com/jdishongh3/agentcage) | Go | Unprivileged Landlock LSM + hand-assembled `seccomp-BPF` kernel cage |
| Layer 4 | [`ironvm-c`](https://github.com/jdishongh3/ironvm-c) | 100% C11 | 130 MIPS bytecode VM with byte-level DIFT taint & `4.64 µs` rollback |
| Layer 5 | [`laminar-cpp`](https://github.com/jdishongh3/laminar-cpp) | 100% C++20 | `O(n)` Thompson NFA→DFA streaming firewall & 5-lane de-obfuscation |
| Layer 6 | [`bytewarden-java`](https://github.com/jdishongh3/bytewarden-java) | 100% Java 21/25 | Zero-ASM JVMS §4 bytecode dataflow & `-javaagent` deserialization RASP |
| Layer 7 | [`mcp-lattice`](https://github.com/jdishongh3/mcp-lattice) | Python | Dual-Lattice IFC & cryptographic MCP manifest rug-pull firewall |
| Layer 8 | [`capchain`](https://github.com/jdishongh3/capchain) | Python / WebCrypto | HMAC-SHA256 Macaroons + RFC 6962 Binary Merkle receipts |
| Layer 9 | [`flowproof`](https://github.com/jdishongh3/flowproof) | Python | Bounded model checker & Branch-and-Bound Minimum Hitting-Set solver |
| Layer 10 | [`trajectory-gap`](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | TrajectoryGate Open-Core (`mcp.lock`, Passkey Quorum, `TCR@N`, ISBN `979-8-1541-3749-9`) |
| Layer 11 | [`purpletrace`](https://github.com/jdishongh3/purpletrace) | Go | Unified MITRE ATT&CK × MITRE ATLAS stateful correlation engine |
| Layer 12 | [`mainframe-aegis`](https://github.com/jdishongh3/mainframe-aegis) | 100% ABAP & COBOL | Bilateral AI → SAP S/4HANA → IBM z/OS cryptographic settlement firewall |
| Layer 13 | [`zk-trajectory`](https://github.com/jdishongh3/zk-trajectory) | 100% Rust + WASM | Zero-dep transparent post-quantum Goldilocks `zk-STARK` compliance prover |
| Layer 14 | [`quorum-pq`](https://github.com/jdishongh3/quorum-pq) | 100% Pure Go | From-scratch FIPS 203 `ML-KEM-768`, `X-Wing`, `XMSS`, `GF(256)` Shamir VSS & `PQ-BFT` |
| **Layer 15** | **[`trinity-pqc`](https://github.com/jdishongh3/trinity-pqc)** | **100% Pure C++20** | **All 3 NIST PQC Standards (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-128f`), PQ X.509v3 & `PQ-TLS 1.3`** |

---

## Author & License

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect & Author of *The Trajectory Gap* (ISBN `979-8-1541-3749-9`).  
Licensed under the [MIT License](./LICENSE).
