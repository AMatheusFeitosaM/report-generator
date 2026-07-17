# Pentest Report Generator

A small toolkit that turns a structured YAML findings file into a
professional penetration test report — in **Markdown** and/or **Word
(.docx)** — with automatic **CVSS 3.1 base score** calculation per finding
and an optional closing **legal/regulatory appendix** connecting findings
to **LGPD (Brazil)**, **GDPR (European Union)**, and the **sectoral/state
framework in the United States**.

Built to close a gap I kept running into after every engagement: findings
tracked in a spreadsheet or notes end up manually retyped into a Word
template, CVSS scores calculated by hand, the executive summary rewritten
from scratch each time, and the connection to compliance obligations left
for the client's legal team to draw entirely on its own. This tool takes
the structured data as the single source of truth and generates a
consistent, audit-ready report from it — closing with the legal framing
that non-technical stakeholders (legal, compliance, the board) actually
need to act on the findings.

## Why this exists

Most public "pentest tools" repos are exploitation-focused. This one is
deliberately about the other half of the job that clients actually pay
for: **the report**, and — increasingly — **what the report means for
their regulatory exposure**. Having spent seven years as a litigation
attorney before moving into offensive security, this is the intersection
I've focused on: clear scope, accurate severity, defensible findings,
actionable remediation, and a plain-language bridge to the data-protection
obligations the finding may implicate.

## Features

- **YAML-first**: findings are written once, in a plain-text format that
  is easy to version-control and diff across re-tests.
- **CVSS 3.1 Base Score calculator built from scratch** (`prg/cvss.py`) —
  no dependency on an external CVSS library, so the scoring math is fully
  auditable. Implements the official FIRST.org formula, including the
  Scope Changed edge case and the specified round-up algorithm.
- **Legal & regulatory appendix** (`prg/legal.py`) — new in this version.
  Each finding can declare which personal-data categories it exposes
  (`pii`, `credentials`, `financial`, `health`, `biometric`, `children`,
  `location`). If any finding declares one, the report closes with a
  section connecting those categories to:
  - **LGPD** (Lei nº 13.709/2018) — general vs. sensitive personal data,
    Art. 46 security duty, Art. 48 ANPD notification;
  - **GDPR** (Regulation (EU) 2016/679) — Art. 4(1)/9(1) definitions,
    Art. 32 security of processing, Art. 33/34 breach notification;
  - **US framework** — state breach-notification statutes, CCPA/CPRA,
    HIPAA, GLBA, COPPA, and state biometric statutes, as applicable.

  A **notification-duty flag** is raised automatically whenever a
  Critical or High finding exposes a declared data category, with the
  applicable notification clocks (LGPD "reasonable time" / GDPR 72 hours /
  US "without unreasonable delay") spelled out. The section is skipped
  entirely if no finding declares any data exposure — no content, no
  section. **This appendix flags potential relevance; it is explicitly
  not a legal opinion** — see the disclaimer the tool always appends,
  and confirm with qualified counsel in each jurisdiction before acting
  on it.
  Jurisdictions can be restricted per engagement via `jurisdictions:` in
  the YAML (defaults to `[br, eu, us]`).
- **Two output formats** from the same input: Markdown (fast to review /
  diff / paste into a wiki) and Word (client-ready deliverable), sharing
  the same executive summary and legal-appendix logic so they never drift
  apart.
- **Findings are auto-sorted by severity** in both the summary table and
  the detailed section — highest risk first, every time.
- **Executive summary is generated from the actual severity counts**, not
  a static template string — it won't silently claim "no critical issues"
  when there are critical issues.
- Small, dependency-light codebase (`PyYAML` + `python-docx`) with unit
  tests covering the CVSS formula against known reference vectors and the
  legal-appendix logic.

## Installation

```bash
git clone https://github.com/AMatheusFeitosaM/pentest-report-generator.git
cd pentest-report-generator
pip install -r requirements.txt

# only if you also want to run the test suite:
pip install -r requirements-dev.txt
```

## Usage

```bash
python -m prg.cli --input examples/sample_findings.yaml --output report --format md,docx
```

- `--input` / `-i`: path to your findings YAML file (see schema below).
- `--output` / `-o`: output path without extension (default: `report`).
- `--format` / `-f`: comma-separated list of `md` and/or `docx` (default: `md`).

## YAML schema

```yaml
engagement:
  client_name: "Acme Corp"
  project_name: "External & Internal Network Penetration Test"
  tester_name: "Your Name"
  tester_title: "Penetration Tester, OSCP"   # optional
  start_date: "2026-06-15"
  end_date: "2026-06-26"
  report_date: "2026-07-01"                 # optional, defaults to end_date
  scope:
    - "External: 203.0.113.0/24"
  methodology: "..."
  jurisdictions: [br, eu, us]                # optional, this is the default

findings:
  - id: "F-01"
    title: "..."
    cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    affected_assets: ["host.example.com"]
    description: "..."
    impact: "..."
    evidence: "..."
    remediation: "..."
    references: ["https://..."]
    status: "Open"                           # Open, Remediated, Accepted Risk, False Positive
    data_exposed: [pii, credentials]          # optional -- drives the legal appendix
```

`data_exposed` accepts any of: `pii`, `credentials`, `financial`, `health`,
`biometric`, `children`, `location`. Omit it (or leave it empty) for
findings that don't touch personal data — the legal appendix only reflects
categories that are actually declared, and is omitted entirely if no
finding declares any.

## Running the tests

```bash
pip install -r requirements.txt pytest
python -m pytest tests/ -v
```
