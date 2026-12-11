# pqscan

Find quantum-vulnerable cryptography in a codebase. pqscan lists every RSA and elliptic-curve
key generation or use, certificate, key file and TLS/SSH setting, with file, line, a risk rating
and a post-quantum replacement.

```
$ pqscan examples/vulnerable-app
17 quantum-vulnerable uses: 3 RSA-2048, 1 ECC, 1 RSA signature, 1 JWT RS256, 1 RSA-1024, ...

CRITICAL  RSA-1024                  keys.py:6
          legacy_key = RSA.generate(1024)
          -> ML-KEM-768 (encryption/key exchange) or ML-DSA-65 (signatures)
HIGH      X25519                    server.go:13
          sessionKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
          -> hybrid X25519MLKEM768, then ML-KEM-768
...
```

## Why

A large quantum computer running Shor's algorithm breaks RSA (factoring) and elliptic-curve
crypto (discrete log): ECDSA, ECDH, Ed25519 and X25519 included. AES-256 and SHA-256 stay safe.
NIST published the replacements in August 2024: ML-KEM (FIPS 203) for key exchange and
ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) for signatures.

## How a quantum computer breaks RSA (Shor's algorithm, in plain words)

1. An RSA public key contains a big number `N = p × q`. Whoever finds `p` and `q` has the
   private key. For a normal computer, factoring a 2048-bit `N` is out of reach.
2. Shor turns factoring into a different question: pick a number `a` and look at
   `a¹ mod N, a² mod N, a³ mod N, ...`. The sequence repeats with some period `r`. Once you
   know `r`, `gcd(a^(r/2) ± 1, N)` usually gives you `p` or `q`.
3. A normal computer can only find `r` by walking the sequence, which takes longer than the age
   of the universe. A quantum computer evaluates the sequence for many `x` at once (superposition),
   then a quantum Fourier transform makes the period show up as an interference pattern. That
   takes polynomial time.
4. The same period-finding trick solves the discrete-log problem behind elliptic curves, so
   ECDSA, ECDH, Ed25519 and X25519 fall too.
5. A 2025 estimate (Gidney) puts RSA-2048 at under a million noisy qubits, running for under a week.
   Nobody has that machine yet. The risk today is that encrypted traffic gets recorded now and
   decrypted once it exists.

Symmetric crypto only gets Grover's square-root speedup: AES-256 keeps about 128-bit strength.

## How lattice crypto resists it (try the demo)

```
pqscan-kyber-demo      # or: python -m pqscan.kyber
```

A toy ML-KEM (Kyber) in pure Python (`src/pqscan/kyber.py`, about 200 lines) that prints
every step:

1. **Alice** picks a random matrix `A`, a small secret `s` and small noise `e`, and publishes
   `t = A·s + e`. Without `e` this is school algebra, and anyone could solve for `s`. With `e`,
   recovering `s` is the *Learning With Errors* problem. It has no hidden period for Shor to
   find, and no known quantum algorithm solves it fast.
2. **Bob** turns a random 32-byte secret into bits, encodes each bit as `0` or `q/2` (1665), and
   hides it under his own noise using Alice's `A` and `t`. He hashes the secret into the shared key.
3. **Alice** computes `v − s·u`. Her secret cancels everything except the message and a little
   noise (around 100, while decoding only breaks past `q/4 = 832`). She rounds each number to 0 or 1
   and hashes the result into the same key.

It is a **toy**: there's no NTT, no compression, no Fujisaki-Okamoto check and no constant-time
code. Real ML-KEM-768 (FIPS 203) ships in OpenSSL 3.5+ and liboqs.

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

Commented-out lines are skipped, and so is any line with a `pqscan: ignore` comment. Code rules run on source files (`.py .go .java .kt .js .ts ...`);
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

## Use it in GitHub Actions

Findings show up in the repo's **Security → Code scanning** tab, with file, line and severity.

```yaml
# .github/workflows/pqscan.yml
name: pqscan
on: [push, pull_request]
jobs:
  pqscan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v5
      - uses: sathvik8317/pqscan@main
        with:
          path: .   # or a subfolder, e.g. src
```

Code scanning is free for public repos. Private repos need GitHub Advanced Security.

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

## License

MIT
