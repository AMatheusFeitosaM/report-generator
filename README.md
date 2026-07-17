# Pentest Report Generator

A small toolkit that turns a structured YAML findings file into a
professional penetration test report — in **Markdown** and/or **Word
(.docx)** — with automatic **CVSS 3.1 base score** calculation per finding.

Built to close a gap I kept running into after every engagement: findings
tracked in a spreadsheet or notes end up manually retyped into a Word
template, CVSS scores calculated by hand (or copy-pasted from an online
calculator), and the executive summary rewritten from scratch each time.
This tool takes the structured data as the single source of truth and
generates a consistent, audit-ready report from it.

## Why this exists

Most public "pentest tools" repos are exploitation-focused. This one is
deliberately about the other half of the job that clients actually pay
for: **the report**. Having spent seven years as a litigation attorney
before moving into offensive security, the reporting stage — clear scope,
accurate severity, defensible findings, actionable remediation — is where
I've focused specific attention, and this tool reflects that.

## Features

- **YAML-first**: findings are written once, in a plain-text format that
  is easy to version-control and diff across re-tests.
- **CVSS 3.1 Base Score calculator built from scratch** (`prg/cvss.py`) —
  no dependency on an external CVSS library, so the scoring math is fully
  auditable. Implements the official FIRST.org formula, including the
  Scope Changed edge case and the specified round-up algorithm.
- **Two output formats** from the same input: Markdown (fast to review /
  diff / paste into a wiki) and Word (client-ready deliverable), sharing
  the same executive summary logic so they never drift apart.
- **Findings are auto-sorted by severity** in both the summary table and
  the detailed section — highest risk first, every time.
- **Executive summary is generated from the actual severity counts**, not
  a static template string — it won't silently claim "no critical issues"
  when there are critical issues.
- Small, dependency-light codebase (`PyYAML` + `python-docx`) with unit
  tests covering the CVSS formula against known reference vectors.

## Installation

```bash
git clone https://github.com/AMatheusFeitosaM/pentest-report-generator.git
cd pentest-report-generator
pip install -r requirements.txt
```

## Usage

```bash
python -m prg.cli --input examples/sample_findings.yaml --output report --format md,docx
```

- `--input` / `-i`: path to your findings YAML file (see schema below).
- `--output` / `-o`: output path without extension (default: `report`).
- `--format` / `-f`: comma-separated list of `md` and/or `docx` (default: `md`).

This generates `report.md` and/or `report.docx` in the current directory,
and prints a one-line severity breakdown to the terminal.

## Findings file schema

```yaml
engagement:
  client_name: "Acme Corp"
  project_name: "External Web Application Penetration Test"
  tester_name: "Your Name"
  tester_title: "Penetration Tester (OSCP)"
  start_date: "2026-07-01"
  end_date: "2026-07-10"
  report_date: "2026-07-14"          # optional, defaults to end_date
  scope:
    - "https://app.example.com"
    - "10.10.20.0/24"
  methodology: >
    Free-text methodology description (OWASP, PTES, etc.).

findings:
  - id: "F-01"
    title: "SQL Injection in /api/v1/invoices?client_id"
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    affected_assets:
      - "https://app.example.com/api/v1/invoices"
    description: "..."
    impact: "..."
    evidence: |
      Raw request/response snippets, terminal output, etc.
    remediation: "..."
    references:
      - "https://owasp.org/www-community/attacks/SQL_Injection"
    status: "Open"   # Open, Remediated, Accepted Risk, False Positive
```

A full working example is in
[`examples/sample_findings.yaml`](examples/sample_findings.yaml), with the
generated output in
[`examples/sample_report.md`](examples/sample_report.md) and
`examples/sample_report.docx`.

## Running the tests

```bash
pip install -r requirements-dev.txt
pytest
```

The CVSS test suite checks the implementation against known reference
vectors (including a Scope Changed case and a zero-impact case), so any
regression in the scoring formula fails loudly.

## Project structure

```
prg/
  cvss.py          CVSS 3.1 base score calculator (from-scratch implementation)
  models.py         Finding / Engagement data model
  loader.py         YAML -> Engagement loading & validation
  report_md.py      Markdown report builder
  report_docx.py    Word (.docx) report builder
  cli.py            Command-line entry point
examples/
  sample_findings.yaml
  sample_report.md
  sample_report.docx
tests/
  test_cvss.py
  test_models.py
```

## Roadmap

- [ ] PDF export (via a headless LibreOffice conversion step)
- [ ] Optional company logo / letterhead injection for the Word template
- [ ] CVSS Temporal and Environmental metric groups
- [ ] `--diff` mode to compare findings across two assessments (re-test tracking)

## About

Built by [Antonio Matheus Feitosa Monteiro](https://www.linkedin.com/in/antonio-matheus-feitosa-monteiro-83b078224/),
OSCP-certified penetration tester and former litigation attorney.
