# pqscan

Find quantum-vulnerable cryptography in a codebase. pqscan lists every RSA and elliptic-curve
key generation or use, with file, line, a risk rating and a post-quantum replacement.

```
$ pqscan examples/vulnerable-app
11 quantum-vulnerable uses: 3 RSA-2048, 1 ECC, 1 RSA signature, 1 JWT RS256, 1 RSA-1024, ...

CRITICAL  RSA-1024        keys.py:6
          legacy_key = RSA.generate(1024)
          -> ML-KEM-768 (encryption/key exchange) or ML-DSA-65 (signatures)
HIGH      X25519          server.go:13
          sessionKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
          -> hybrid X25519MLKEM768, then ML-KEM-768
...
```

## Why

A large quantum computer running Shor's algorithm breaks RSA (factoring) and elliptic-curve
crypto (discrete log): ECDSA, ECDH, Ed25519 and X25519 included. AES-256 and SHA-256 stay safe.
NIST published the replacements in August 2024: ML-KEM (FIPS 203) for key exchange and
ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) for signatures.

## Risk levels

| Risk | Meaning |
|---|---|
| CRITICAL | Weak today, no quantum computer needed (RSA under 2048 bits) |
| HIGH | Key exchange or general-purpose keys. Traffic recorded now can be decrypted later ("harvest now, decrypt later") |
| MEDIUM | Signatures. Only forgeable once a quantum computer exists |

## What it detects

| Language | Patterns |
|---|---|
| Python | `cryptography` RSA/EC/Ed25519/X25519 keygen, `ec.ECDSA`, `ec.ECDH`; pycryptodome `RSA.generate` |
| Go | `rsa.GenerateKey`, `ecdsa.GenerateKey`, `ecdh.P256/P384/P521/X25519`, `ed25519.GenerateKey` |
| Java/Kotlin | `KeyPairGenerator` RSA/EC, `Signature` *withRSA/*withECDSA, `KeyAgreement` ECDH |
| JS/TS | `generateKeyPair(Sync)` rsa/ec, `createECDH` |
| Any source file | JWT algorithms RS*/PS*/ES* |

Commented-out lines are skipped. Only source files are scanned (`.py .go .java .kt .js .ts ...`).

## Install

```
pip install -e .
pqscan path/to/repo
```

Tests: `pip install -e .[dev]` then `pytest`.

## Limits

- Regex-based: a key size held in a variable shows as plain `RSA`, not `RSA-2048`.
- Test files are reported like any other file.
- Certificates, TLS and SSH configs are not scanned yet.
