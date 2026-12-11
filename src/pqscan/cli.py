"""pqscan PATH: list quantum-vulnerable crypto with file, line and a suggested replacement."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from pqscan import __version__
from pqscan.report import ordered, to_cyclonedx, to_json, to_sarif
from pqscan.rules import Finding
from pqscan.scanner import is_test_path, scan

FORMATS = {"json": to_json, "cyclonedx": to_cyclonedx}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqscan", description="Find quantum-vulnerable cryptography in a codebase."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", type=Path)
    parser.add_argument(
        "--format", choices=["text", *FORMATS, "sarif"], default="text",
        help="text (default), json, cyclonedx (a CBOM) or sarif (GitHub code scanning)",
    )
    args = parser.parse_args(argv)

    if not args.path.exists():
        print(f"error: {args.path} does not exist", file=sys.stderr)
        return 2
    findings = scan(args.path)
    if args.format == "text":
        print(format_report(findings))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(findings, base=sarif_base(args.path)), indent=2))
    else:
        print(json.dumps(FORMATS[args.format](findings), indent=2))
    return 0


def sarif_base(path: Path) -> str:
    """The scan folder relative to the current folder, e.g. 'src/', or '' if it is outside."""
    folder = path if path.is_dir() else path.parent
    try:
        rel = folder.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return ""
    return "" if rel == "." else rel + "/"


def format_report(findings: list[Finding]) -> str:
    if not findings:
        return "No quantum-vulnerable crypto found."
    counts = Counter(f.algorithm for f in findings).most_common()
    lines = [
        f"{len(findings)} quantum-vulnerable uses: "
        + ", ".join(f"{n} {alg}" for alg, n in counts),
    ]
    in_tests = sum(is_test_path(f.path) for f in findings)
    if in_tests:
        lines.append(f"{in_tests} of them are in test files, listed last.")
    lines.append("")
    for f in ordered(findings):
        test = " (test)" if is_test_path(f.path) else ""
        lines.append(f"{f.risk.upper():<9} {f.algorithm:<25} {f.path}:{f.line}{test}")
        lines.append(f"          {f.snippet}")
        lines.append(f"          -> {f.replacement}")
    return "\n".join(lines)
