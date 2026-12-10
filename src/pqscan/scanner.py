"""Walk a path and collect findings from every source file."""

from pathlib import Path

from pqscan.rules import Finding, match_rules
from pqscan.walker import iter_files, read_text

SOURCE_EXTS = {".py", ".java", ".kt", ".go", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"}


def scan(root: Path) -> list[Finding]:
    findings = []
    for path in iter_files(root):
        if path.suffix.lower() not in SOURCE_EXTS:
            continue
        text = read_text(path)
        if text is None:
            continue
        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        findings.extend(match_rules(text, rel))
    return findings
