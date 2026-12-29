"""Command-line interface for the scam detector.

Usage examples:
    python -m scam_detector "Your account will be suspended, click http://paypa1.com/verify"
    python -m scam_detector --url "http://amaz0n-secure-login.xyz/confirm"
    python -m scam_detector --file message.txt --json
    python -m scam_detector --web --port 8000
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List

from .detector import detect
from .models import RiskLevel

_LEVEL_STYLE = {
    RiskLevel.LOW: "\033[92m",       # green
    RiskLevel.MEDIUM: "\033[93m",    # yellow
    RiskLevel.HIGH: "\033[91m",      # red
    RiskLevel.CRITICAL: "\033[1;91m",  # bold red
}
_RESET = "\033[0m"


def format_report(report) -> str:
    """Pretty-print a report for the terminal."""
    color = _LEVEL_STYLE.get(report.level, "")
    lines = [
        "",
        "=" * 72,
        f"  INPUT : {report.input[:120]}",
        f"  SCORE : {report.score:.1f}/100",
        f"  VERDICT: {color}{report.level}{_RESET}",
        "=" * 72,
    ]
    if report.categories:
        lines.append(f"  Categories: {', '.join(report.categories)}")
        lines.append("")
    if report.findings:
        lines.append("  Indicators found:")
        for f in report.findings:
            lines.append(f"  [+{f.weight:.0f}] {f.title} — {f.description}")
            if f.evidence:
                lines.append(f"          evidence: {f.evidence}")
        lines.append("")
    if report.urls:
        lines.append("  Links found in the text:")
        for u in report.urls:
            lines.append(f"    - {u}")
        lines.append("")
    if report.summary:
        lines.append(f"  {report.summary}")
        lines.append("")
    lines.append("  Recommendations:")
    for r in report.recommendations:
        lines.append(f"    • {r}")
    lines.append("=" * 72)
    return "\n".join(lines)


def _collect_inputs(args) -> List[str]:
    inputs: List[str] = []
    inputs.extend(args.inputs or [])
    if args.url:
        inputs.append(args.url)
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                inputs.append(fh.read())
        except OSError as exc:
            print(f"error: could not read file '{args.file}': {exc}", file=sys.stderr)
            sys.exit(2)
    return inputs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scam-detector",
        description="Detect scam links and scam messages (offline heuristics).",
    )
    parser.add_argument("inputs", nargs="*", help="Text to analyze (URLs or messages).")
    parser.add_argument("--url", help="Analyze a single URL.")
    parser.add_argument("--file", help="Analyze text from a file.")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text.")
    parser.add_argument("--web", action="store_true", help="Start the web UI.")
    parser.add_argument("--port", type=int, default=8000, help="Port for the web UI.")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.web:
        from .web_app import run_server
        run_server(args.port)
        return 0

    inputs = _collect_inputs(args)
    if not inputs:
        build_parser().print_help()
        return 1

    reports = [detect(item) for item in inputs]

    if args.json:
        payload = [r.to_dict() for r in reports]
        print(json.dumps(payload if len(payload) > 1 else payload[0], indent=2, ensure_ascii=False))
    else:
        for report in reports:
            print(format_report(report))

    # Exit code reflects the worst verdict (useful for scripting)
    worst = max(reports, key=lambda r: r.score)
    return 0 if worst.level in (RiskLevel.LOW, RiskLevel.MEDIUM) else 0


if __name__ == "__main__":
    sys.exit(main())
