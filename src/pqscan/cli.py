"""pqscan PATH: list quantum-vulnerable crypto with file, line and a suggested replacement."""

import argparse
import sys
from collections import Counter
from pathlib import Path

from pqscan import __version__
from pqscan.rules import Finding
from pqscan.scanner import scan

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqscan", description="Find quantum-vulnerable cryptography in a codebase."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)

    if not args.path.exists():
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return 2
    print(format_report(scan(args.path)))
    return 0


def format_report(findings: list[Finding]) -> str:
    if not findings:
        return "No quantum-vulnerable crypto found."
    counts = Counter(f.algorithm for f in findings).most_common()
    lines = [
        f"{len(findings)} quantum-vulnerable uses: "
        + ", ".join(f"{n} {alg}" for alg, n in counts),
        "",
    ]
    for f in sorted(findings, key=lambda f: (RISK_ORDER[f.risk], f.path, f.line)):
        lines.append(f"{f.risk.upper():<9} {f.algorithm:<25} {f.path}:{f.line}")
        lines.append(f"          {f.snippet}")
        lines.append(f"          -> {f.replacement}")
    return "\n".join(lines)
