"""Machine-readable reports: plain JSON, a CycloneDX 1.6 CBOM, and SARIF 2.1.0."""

import re
import uuid
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone

from pqscan import __version__
from pqscan.rules import Finding
from pqscan.scanner import is_test_path

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2}


def ordered(findings: list[Finding]) -> list[Finding]:
    """Non-test findings first, then by risk, path and line."""
    return sorted(findings, key=lambda f: (is_test_path(f.path), RISK_ORDER[f.risk], f.path, f.line))


def _size(f: Finding) -> str | None:
    m = re.search(r"-(\d+)\b", f.algorithm)
    return m.group(1) if m else None


# ---------- JSON ----------

def to_json(findings: list[Finding]) -> dict:
    found = ordered(findings)
    by_risk = Counter(f.risk for f in found)
    return {
        "tool": "pqscan",
        "version": __version__,
        "summary": {
            "total": len(found),
            "in_tests": sum(is_test_path(f.path) for f in found),
            "by_risk": {r: by_risk[r] for r in RISK_ORDER if by_risk[r]},
            "by_algorithm": dict(Counter(f.algorithm for f in found).most_common()),
        },
        "findings": [asdict(f) | {"test": is_test_path(f.path)} for f in found],
    }


# ---------- CycloneDX 1.6 CBOM ----------

PRIMITIVE = {
    "RSA_KEYGEN": "pke",
    "ECC_KEYGEN": "other",
    "ECDSA": "signature",
    "RSA_SIGNATURE": "signature",
    "ED25519": "signature",
    "JWT_ASYMMETRIC": "signature",
    "ECDH": "key-agree",
    "X25519": "key-agree",
}
PROTOCOL = {"SSH_KEX_NO_PQ": "ssh", "TLS_OLD_PROTOCOL": "tls", "TLS_GROUPS_NO_PQ": "tls"}
MATERIAL = {"PRIVATE_KEY": "private-key", "SSH_PUBLIC_KEY": "public-key"}


def _crypto_properties(f: Finding) -> dict:
    size = _size(f)
    if f.rule_id in PRIMITIVE:
        props = {"primitive": PRIMITIVE[f.rule_id], "nistQuantumSecurityLevel": 0}
        if size:
            props["parameterSetIdentifier"] = size
        return {"assetType": "algorithm", "algorithmProperties": props}
    if f.rule_id == "CERTIFICATE":
        return {"assetType": "certificate", "certificateProperties": {"subjectName": f.snippet}}
    if f.rule_id in MATERIAL:
        props = {"type": MATERIAL[f.rule_id]}
        if size:
            props["size"] = int(size)
        return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props}
    return {"assetType": "protocol", "protocolProperties": {"type": PROTOCOL.get(f.rule_id, "other")}}


def to_cyclonedx(findings: list[Finding]) -> dict:
    # One component per algorithm, listing every place it occurs. Certificates, keys and
    # config settings are each their own asset.
    groups: dict[tuple, list[Finding]] = {}
    for f in ordered(findings):
        key = (f.rule_id, f.algorithm, f.risk)
        if f.rule_id not in PRIMITIVE:
            key += (f.path, f.line)
        groups.setdefault(key, []).append(f)

    components = []
    for i, group in enumerate(groups.values(), start=1):
        f = group[0]
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-{i}",
                "name": f.algorithm,
                "cryptoProperties": _crypto_properties(f),
                "evidence": {"occurrences": [{"location": g.path, "line": g.line} for g in group]},
                "properties": [
                    {"name": "pqscan:risk", "value": f.risk},
                    {"name": "pqscan:replacement", "value": f.replacement},
                ],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {
                "components": [{"type": "application", "name": "pqscan", "version": __version__}]
            },
        },
        "components": components,
    }


# ---------- SARIF 2.1.0 (GitHub code scanning) ----------

SECURITY_SEVERITY = {"critical": "9.0", "high": "7.5", "medium": "5.0"}
LEVEL = {"critical": "error", "high": "error", "medium": "warning"}


def to_sarif(findings: list[Finding], base: str = "") -> dict:
    """base: folder prefix for the uris, so GitHub can find files from the repo root."""
    found = ordered(findings)
    rules: dict[str, dict] = {}
    for f in found:
        rule = rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "shortDescription": {"text": f"Quantum-vulnerable cryptography ({f.rule_id})"},
                "help": {"text": f.replacement},
                "properties": {
                    "security-severity": SECURITY_SEVERITY[f.risk],
                    "tags": ["security", "cryptography", "post-quantum"],
                },
            },
        )
        # A rule's severity is the worst seen for it (RSA-1024 makes RSA_KEYGEN critical).
        rule["properties"]["security-severity"] = max(
            rule["properties"]["security-severity"], SECURITY_SEVERITY[f.risk], key=float
        )
    results = [
        {
            "ruleId": f.rule_id,
            "level": "note" if is_test_path(f.path) else LEVEL[f.risk],
            "message": {
                "text": f"{f.algorithm} is quantum-vulnerable ({f.risk}). Replace with: {f.replacement}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": base + f.path},
                        "region": {"startLine": f.line},
                    }
                }
            ],
        }
        for f in found
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "pqscan", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
