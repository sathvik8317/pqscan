"""TOY ML-KEM (Kyber) in pure Python, to show how lattice key exchange works.

NOT SECURE, never use it for real data. Left out on purpose, to keep the idea visible:
the NTT (fast multiplication), ciphertext compression, the Fujisaki-Okamoto re-encryption
check, constant-time code and the exact FIPS 203 byte encodings.
For real ML-KEM use OpenSSL 3.5+ or liboqs.

Run it: pqscan-kyber-demo   (or: python -m pqscan.kyber)
"""

import hashlib
import secrets

N = 256  # coefficients per polynomial (same as ML-KEM)
Q = 3329  # the modulus (same as ML-KEM)
K = 2  # polynomials per vector (ML-KEM-512 uses 2, ML-KEM-768 uses 3)
HALF_Q = (Q + 1) // 2  # 1665: a 1 bit is encoded as "about half of q"

Poly = list[int]


# ---------- polynomial arithmetic in Z_q[X]/(X^N + 1) ----------

def poly_add(a: Poly, b: Poly) -> Poly:
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a: Poly, b: Poly) -> Poly:
    return [(x - y) % Q for x, y in zip(a, b)]


def poly_mul(a: Poly, b: Poly) -> Poly:
    """Multiply, then wrap around: X^N = -1, so the high half is subtracted from the low half."""
    full = [0] * (2 * N)
    for i, ai in enumerate(a):
        if ai:
            full[i : i + N] = [f + ai * bj for f, bj in zip(full[i : i + N], b)]
    return [(full[i] - full[i + N]) % Q for i in range(N)]


def _small_poly() -> Poly:
    """Centered binomial noise with eta = 2: each coefficient is -2..2, mostly 0 or +-1."""
    out = []
    for _ in range(N):
        x = secrets.randbits(4)
        out.append((x & 1) + (x >> 1 & 1) - (x >> 2 & 1) - (x >> 3 & 1))
    return out


def _small_vec() -> list[Poly]:
    return [_small_poly() for _ in range(K)]


def _uniform_poly() -> Poly:
    return [secrets.randbelow(Q) for _ in range(N)]


def _mat_vec(A: list[list[Poly]], v: list[Poly], transpose: bool = False) -> list[Poly]:
    out = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = poly_add(acc, poly_mul(v[j], A[j][i] if transpose else A[i][j]))
        out.append(acc)
    return out


def _dot(u: list[Poly], v: list[Poly]) -> Poly:
    acc = [0] * N
    for j in range(K):
        acc = poly_add(acc, poly_mul(v[j], u[j]))
    return acc


# ---------- the scheme ----------

def keygen():
    """Public key (A, t = A*s + e); secret key s. s and e are small, A is random."""
    A = [[_uniform_poly() for _ in range(K)] for _ in range(K)]
    s, e = _small_vec(), _small_vec()
    t = [poly_add(x, y) for x, y in zip(_mat_vec(A, s), e)]
    return (A, t), s


def _encrypt(public, bits: list[int]):
    A, t = public
    r, e1, e2 = _small_vec(), _small_vec(), _small_poly()
    u = [poly_add(x, y) for x, y in zip(_mat_vec(A, r, transpose=True), e1)]
    v = poly_add(poly_add(_dot(t, r), e2), [b * HALF_Q for b in bits])
    return u, v


def _noisy_message(secret, ciphertext) -> Poly:
    """v - s*u = message*HALF_Q + (e*r + e2 - s*e1): the message plus a little noise."""
    u, v = ciphertext
    return poly_sub(v, _dot(u, secret))


def _decode(w: Poly) -> list[int]:
    return [1 if Q // 4 < c < 3 * Q // 4 else 0 for c in w]


def _bits(data: bytes) -> list[int]:
    return [byte >> i & 1 for byte in data for i in range(8)]


def _bytes(bits: list[int]) -> bytes:
    return bytes(sum(bits[8 * n + i] << i for i in range(8)) for n in range(len(bits) // 8))


def _key(message: bytes) -> bytes:
    return hashlib.sha3_256(b"pqscan-toy-kem" + message).digest()


def encaps(public):
    """Bob: pick a random 32-byte secret, encrypt it, and hash it into the shared key."""
    message = secrets.token_bytes(N // 8)
    return _encrypt(public, _bits(message)), _key(message)


def decaps(secret, ciphertext) -> bytes:
    """Alice: remove s*u, round each coefficient to 0 or 1, and hash the result."""
    return _key(_bytes(_decode(_noisy_message(secret, ciphertext))))


# ---------- the walkthrough ----------

def _centered(c: int) -> int:
    return c - Q if c > Q // 2 else c


def _show(poly: Poly, centered: bool = False) -> str:
    values = [_centered(c) for c in poly[:8]] if centered else poly[:8]
    return "[" + ", ".join(str(c) for c in values) + ", ...]"


def main(argv: list[str] | None = None) -> int:
    print("TOY ML-KEM (Kyber) demo: how lattice key exchange works. NOT for real use.")
    print(f"Numbers are mod q = {Q}. Each polynomial has {N} of them. k = {K} (like ML-KEM-512).\n")

    print("1. Alice makes a key pair")
    A = [[_uniform_poly() for _ in range(K)] for _ in range(K)]
    s, e = _small_vec(), _small_vec()
    t = [poly_add(x, y) for x, y in zip(_mat_vec(A, s), e)]
    print(f"   secret s (small):         {_show(s[0])}")
    print(f"   noise  e (small):         {_show(e[0])}")
    print(f"   public A (random):        {_show(A[0][0])}")
    print(f"   public t = A*s + e:       {_show(t[0])}")
    print("   Without e, t = A*s is school algebra: anyone could solve it for s.")
    print("   With e, recovering s is 'Learning With Errors'. No fast algorithm is known,")
    print("   on normal or quantum computers. That is the whole security idea.\n")

    print("2. Bob encapsulates a shared secret")
    message = secrets.token_bytes(N // 8)
    ciphertext = _encrypt((A, t), _bits(message))
    bob_key = _key(message)
    print(f"   random 32-byte secret m:  {message.hex()[:16]}...")
    print(f"   each bit of m becomes 0 or {HALF_Q} (about q/2), hidden under Bob's own noise")
    print(f"   ciphertext: u ({K} polynomials) + v (1 polynomial) = {(K + 1) * N} numbers")
    print(f"   Bob's key = SHA3-256(m):  {bob_key.hex()[:16]}...\n")

    print("3. Alice decapsulates")
    w = _noisy_message(s, ciphertext)
    expected = _bits(message)
    noise = max(abs(_centered((c - b * HALF_Q) % Q)) for c, b in zip(w, expected))
    alice_key = _key(_bytes(_decode(w)))
    print(f"   v - s*u (bit + noise):    {_show(w, centered=True)}")
    print(f"   near 0 means bit 0, near +-{HALF_Q} means bit 1.")
    print(f"   largest noise: {noise}. Decoding only breaks past {Q // 4} (q/4).")
    print(f"   Alice's key:              {alice_key.hex()[:16]}...\n")

    print(f"Keys match: {'yes' if alice_key == bob_key else 'NO'}\n")
    print("TOY: no NTT, no compression, no Fujisaki-Okamoto check, not constant-time.")
    print("Real ML-KEM-768 (FIPS 203) ships in OpenSSL 3.5+ and liboqs.")
    return 0 if alice_key == bob_key else 1


if __name__ == "__main__":
    raise SystemExit(main())
