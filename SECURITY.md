# Security Policy & Cryptographic Engineering Scope

## Defensive Purpose & Zero-Dependency Assurance

`trinity-pqc` (`https://github.com/jdishongh3/trinity-pqc`) is a clean-room, zero-dependency C++20 reference implementation of all three finalized NIST Post-Quantum Cryptography standards (**FIPS 203 `ML-KEM-768`**, **FIPS 204 `ML-DSA-65`**, **FIPS 205 `SLH-DSA-SHAKE-128f`**), paired with **FIPS 202 Keccak**, **RFC 7748 `X25519`**, **RFC 8439 `ChaCha20-Poly1305`**, native ASN.1 DER **PQ X.509v3 PKI**, a loopback **`PQ-TLS 1.3`** mutual-auth wire transport, and an `rdtsc` Dudect constant-time timing auditor.

The compiled binary links **zero** external cryptographic libraries (no OpenSSL, no liboqs, no libsodium). When the optional `openssl-interop` subcommand is invoked, the host `openssl` CLI is spawned strictly as an external, independent verification oracle.

## Reporting a Vulnerability

If you discover a cryptographic flaw, timing side-channel, DER parsing defect, or protocol validation bypass, please open a private GitHub Security Advisory at `https://github.com/jdishongh3/trinity-pqc/security/advisories/new`.
