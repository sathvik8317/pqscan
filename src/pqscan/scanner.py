"""Walk a path and collect findings from every file worth reading."""

from pathlib import Path

from pqscan.keys import scan_der, scan_pem, scan_ssh_pubkeys
from pqscan.rules import CONFIG_RULES, Finding, match_rules
from pqscan.walker import MAX_BYTES, iter_files, read_text

SOURCE_EXTS = {".py", ".java", ".kt", ".go", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"}
DOC_EXTS = {".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm"}
CERT_EXTS = {".der", ".cer", ".crt"}  # may be binary DER


def scan(root: Path) -> list[Finding]:
    findings = []
    for path in iter_files(root):
        ext = path.suffix.lower()
        if ext in DOC_EXTS:
            continue
        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        if ext in CERT_EXTS and path.stat().st_size <= MAX_BYTES:
            data = path.read_bytes()
            if b"-----BEGIN" not in data:
                findings.extend(scan_der(data, rel))
                continue
        text = read_text(path)
        if text is None:
            continue
        if ext in SOURCE_EXTS:
            findings.extend(match_rules(text, rel))
        findings.extend(match_rules(text, rel, CONFIG_RULES))
        findings.extend(scan_pem(text, rel))
        findings.extend(scan_ssh_pubkeys(text, rel))
    return findings
