"""Command-line interface: ``steal-audit scan <path...>``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .detectors import SEVERITY_RANK, Finding, run_on_file
from .report import render_json, render_markdown


def _collect_sol_files(paths: list[str], parser: argparse.ArgumentParser) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(sorted(path.rglob("*.sol")))
        else:
            parser.error(f"path does not exist: {raw}")
    return files


def _scan(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    files = _collect_sol_files(args.paths, parser)
    findings: list[Finding] = []
    for file_path in files:
        findings.extend(run_on_file(file_path))
    if args.json:
        print(render_json(findings))
    else:
        print(render_markdown(findings, files_scanned=len(files)))
    threshold = SEVERITY_RANK[args.fail_on]
    if any(SEVERITY_RANK[f.severity] <= threshold for f in findings):
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="steal-audit",
        description=(
            "Scan Solidity source for direct-steal vulnerability classes: "
            "flaws that let an attacker take funds directly."
        ),
    )
    parser.add_argument("--version", action="version", version=f"steal-audit {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Scan Solidity files or directories")
    scan.add_argument("paths", nargs="+", help="Solidity files or directories to scan")
    scan.add_argument("--json", action="store_true", help="Emit findings as JSON")
    scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default="critical",
        help="Exit non-zero when a finding at or above this severity exists (default: critical)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _scan(args, parser)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
