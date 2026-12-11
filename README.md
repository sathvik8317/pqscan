# pqscan

Find quantum-vulnerable cryptography in a codebase. pqscan lists every RSA and elliptic-curve
key generation or use, certificate, key file and TLS/SSH setting, with file, line, a risk rating
and a post-quantum replacement.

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
| CRITICAL | Weak today, no quantum computer needed (RSA under 2048 bits, DSA, TLS 1.0/1.1) |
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

| Files | What is reported |
|---|---|
| Certificates (PEM, or DER `.der/.cer/.crt`) | key type and size, e.g. `RSA-2048 certificate`, `ECDSA P-256 certificate` |
| Private keys (PEM, PKCS#8, OpenSSH) | key type and size; the finding shows only the `BEGIN` line, never key material |
| SSH public keys (`authorized_keys`, `known_hosts`, `*.pub`) | `SSH RSA-3072`, `SSH Ed25519`, `SSH DSA` |
| `sshd_config` / `ssh_config` | `KexAlgorithms` without `mlkem768x25519-sha256` or `sntrup761x25519` |
| nginx / Apache | TLS 1.0/1.1 still allowed; `ssl_ecdh_curve` / `Groups` without `X25519MLKEM768` |

Commented-out lines are skipped. Code rules run on source files (`.py .go .java .kt .js .ts ...`);
key, certificate and config checks run on every text file except docs (`.md .txt .rst .html`).

## Output formats

```
pqscan . --format text        # default, for people
pqscan . --format json        # summary + every finding
pqscan . --format cyclonedx   # crypto bill of materials (CycloneDX 1.6 CBOM)
pqscan . --format sarif       # SARIF 2.1.0, for GitHub code scanning
```

- **CycloneDX CBOM:** one `cryptographic-asset` component per algorithm, with every place it
  occurs (`evidence.occurrences`, file and line) and `nistQuantumSecurityLevel: 0`.
  Certificates, key files and TLS/SSH settings are each their own asset. Risk and replacement
  are in `properties` (`pqscan:risk`, `pqscan:replacement`). Tests validate it against the
  official 1.6 schema.
- **SARIF:** critical/high give `error`, medium gives `warning`, findings in test files give `note`.
  Each rule has a `security-severity` (9.0 / 7.5 / 5.0) so GitHub shows a severity. Run pqscan
  from the repo root so paths match, then upload the file with GitHub's `upload-sarif` action.

## Test files

Findings in test code and test data (`tests/`, `testdata/`, `__tests__/`, `*_test.go`,
`test_*.py`, `*.spec.ts`, `*Test.java`, ...) are still reported, but listed last and marked
`(test)`. On rclone, 23 of 25 findings are in tests; the 2 that matter come first.

## Install

```
pip install -e .
pqscan path/to/repo
```

Tests: `pip install -e .[dev]` then `pytest` (the dev extra adds the CycloneDX schema validator).

## Limits

- Regex-based: a key size held in a variable shows as plain `RSA`, not `RSA-2048`.
- Apache `SSLProtocol all` (which can still allow TLS 1.0) and cipher lists (`ssl_ciphers`) are not checked.
- A TLS/SSH config that never sets key-exchange groups is not flagged: pqscan can't tell which OpenSSL/OpenSSH version will run it.
