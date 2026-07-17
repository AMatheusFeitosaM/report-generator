"""
CLI entry point.

Usage:
    python -m prg.cli --input examples/sample_findings.yaml --output report --format md,docx
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .loader import load_engagement
from .report_md import build_markdown
from .report_docx import build_docx


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="prg",
        description="Generates professional penetration test reports "
        "(Markdown and/or Word) from a structured YAML findings file, "
        "with automatic CVSS 3.1 base score calculation and an optional "
        "legal/regulatory appendix (LGPD, GDPR, US frameworks) when "
        "findings declare personal-data exposure.",
    )
    parser.add_argument(
        "--input", "-i", required=True, help="Path to the findings YAML file."
    )
    parser.add_argument(
        "--output",
        "-o",
        default="report",
        help="Output file path without extension (default: 'report').",
    )
    parser.add_argument(
        "--format",
        "-f",
        default="md",
        help="Comma-separated output formats: md,docx (default: md).",
    )
    args = parser.parse_args(argv)

    formats = {f.strip().lower() for f in args.format.split(",") if f.strip()}
    invalid = formats - {"md", "docx"}
    if invalid:
        print(f"Formato(s) inválido(s): {', '.join(invalid)}. Use md e/ou docx.", file=sys.stderr)
        return 1

    try:
        eng = load_engagement(args.input)
    except Exception as e:  # noqa: BLE001 - surface a clean CLI error
        print(f"Erro ao carregar '{args.input}': {e}", file=sys.stderr)
        return 2

    output_base = Path(args.output)

    if "md" in formats:
        md_path = output_base.with_suffix(".md")
        md_path.write_text(build_markdown(eng), encoding="utf-8")
        print(f"Relatório Markdown gerado: {md_path}")

    if "docx" in formats:
        docx_path = output_base.with_suffix(".docx")
        build_docx(eng, str(docx_path))
        print(f"Relatório Word gerado: {docx_path}")

    counts = eng.severity_counts()
    total = sum(counts.values())
    summary = " · ".join(f"{k}: {v}" for k, v in counts.items() if v > 0)
    print(f"\n{total} finding(s) processado(s) — {summary}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
