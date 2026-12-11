"""Certificates and keys: read the real key type and size with the cryptography library."""

import re

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x25519

from pqscan.rules import CURVES, KEM, Finding
from pqscan.walker import line_at

CERT_FIX = "ML-DSA-65 certificate (or a hybrid/composite one) once your CA offers it"
KEY_FIX = "move this key out of the repo, then " + KEM
SIGNATURE_ONLY = {"Ed25519", "Ed448"}

PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)


def describe(public_key, ec_name: str = "ECDSA") -> tuple[str, bool] | None:
    """Return (label, weak_today) for a quantum-vulnerable public key, or None."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}", public_key.key_size < 2048
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = public_key.curve.name
        return f"{ec_name} {CURVES.get(curve, curve)}", False
    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return "Ed25519", False
    if isinstance(public_key, ed448.Ed448PublicKey):
        return "Ed448", False
    if isinstance(public_key, x25519.X25519PublicKey):
        return "X25519", False
    # Last: cryptography warns when the deprecated dsa module is touched.
    if isinstance(public_key, dsa.DSAPublicKey):
        return f"DSA-{public_key.key_size}", True
    return None


def _cert_finding(certificate: x509.Certificate, path: str, line: int) -> Finding | None:
    described = describe(certificate.public_key())
    if described is None:
        return None
    label, weak = described
    subject = certificate.subject.rfc4514_string()[:120]
    return Finding(
        "CERTIFICATE", f"{label} certificate", "critical" if weak else "medium", CERT_FIX,
        path, line, subject,
    )


def scan_pem(text: str, path: str) -> list[Finding]:
    if "-----BEGIN" not in text:
        return []
    findings = []
    for m in PEM_BLOCK.finditer(text):
        kind, block, line = m.group(1), m.group(0).encode(), line_at(text, m.start())
        if kind == "CERTIFICATE":
            try:
                finding = _cert_finding(x509.load_pem_x509_certificate(block), path, line)
            except ValueError:
                continue
        elif kind.endswith("PRIVATE KEY"):
            finding = _private_key_finding(kind, block, path, line)
        else:
            continue
        if finding:
            findings.append(finding)
    return findings


def _private_key_finding(kind: str, block: bytes, path: str, line: int) -> Finding | None:
    """The snippet is only the BEGIN line: key material is never copied into a finding."""
    begin = f"-----BEGIN {kind}-----"
    try:
        if kind == "OPENSSH PRIVATE KEY":
            key = serialization.load_ssh_private_key(block, password=None)
        else:
            key = serialization.load_pem_private_key(block, password=None)
    except TypeError:  # password-protected
        return Finding("PRIVATE_KEY", "encrypted private key", "high", KEY_FIX, path, line, begin)
    except (ValueError, UnsupportedAlgorithm):
        if kind == "ENCRYPTED PRIVATE KEY":
            return Finding("PRIVATE_KEY", "encrypted private key", "high", KEY_FIX, path, line, begin)
        return None
    described = describe(key.public_key(), ec_name="ECC")
    if described is None:
        return None
    label, weak = described
    risk = "critical" if weak else "medium" if label in SIGNATURE_ONLY else "high"
    return Finding("PRIVATE_KEY", f"{label} private key", risk, KEY_FIX, path, line, begin)


def scan_der(data: bytes, path: str) -> list[Finding]:
    try:
        certificate = x509.load_der_x509_certificate(data)
    except ValueError:
        return []
    finding = _cert_finding(certificate, path, 1)
    return [finding] if finding else []


SSH_FIX = (
    "OpenSSH has no post-quantum key type yet: keep keys modern (Ed25519) and make "
    "key exchange use mlkem768x25519-sha256"
)
SSH_PUBKEY = re.compile(
    r"(?<![\w-])(?P<type>ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|ecdsa-sha2-nistp(?:256|384|521))"
    r"\s+(?P<blob>AAAA[A-Za-z0-9+/]+=*)(?P<comment>[^\n]*)"
)
SSH_LABELS = {
    "ssh-dss": "SSH DSA",
    "ssh-ed25519": "SSH Ed25519",
    "ssh-ed448": "SSH Ed448",
    "ecdsa-sha2-nistp256": "SSH ECDSA P-256",
    "ecdsa-sha2-nistp384": "SSH ECDSA P-384",
    "ecdsa-sha2-nistp521": "SSH ECDSA P-521",
}


def scan_ssh_pubkeys(text: str, path: str) -> list[Finding]:
    if "ssh-" not in text and "ecdsa-sha2-" not in text:
        return []
    findings = []
    for m in SSH_PUBKEY.finditer(text):
        kind, blob = m.group("type"), m.group("blob")
        weak = kind == "ssh-dss"
        if kind == "ssh-rsa":
            label = "SSH RSA"
            try:
                size = serialization.load_ssh_public_key(f"{kind} {blob}".encode()).key_size
                label, weak = f"SSH RSA-{size}", size < 2048
            except (ValueError, UnsupportedAlgorithm):
                pass
        else:
            label = SSH_LABELS[kind]
        short = f"{kind} {blob[:12]}... {m.group('comment').strip()}".strip()
        findings.append(
            Finding(
                "SSH_PUBLIC_KEY", label, "critical" if weak else "medium", SSH_FIX,
                path, line_at(text, m.start()), short,
            )
        )
    return findings
