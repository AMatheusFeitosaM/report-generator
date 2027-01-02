# Pentest Report Generator

A small toolkit that turns a structured YAML findings file into a
penetration test report, in **Markdown** and/or **Word (.docx)**, with
automatic **CVSS 3.1 base score** calculation and a mapping of each tested
control to **U.S. regulations**: the HIPAA Security Rule, the FTC Safeguards
Rule (GLBA) and the NYDFS Cybersecurity Regulation.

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
their regulatory exposure**. I have practiced law since 2017 and worked in
offensive security since 2022, alongside my legal practice. This is the
intersection I've focused on: clear scope, accurate severity, defensible findings,
actionable remediation, and a plain-language bridge to the data-protection
obligations the finding may implicate.

## Features

- **YAML-first**: findings are written once, in a plain-text format that
  is easy to version-control and diff across re-tests.
- **CVSS 3.1 Base Score calculator built from scratch** (`prg/cvss.py`) —
  no dependency on an external CVSS library, so the scoring math is fully
  auditable. Implements the official FIRST.org formula, including the
  Scope Changed edge case and the specified round-up algorithm.
- **U.S. regulatory control testing** (`prg/regulations.py`, `prg/legal.py`).
  Declare which regulations the client confirmed (`hipaa`, `glba`, `nydfs`)
  and which controls you tested. The report shows, per provision, whether the
  control was effective as tested, deficient, or **not tested**.
  - A control is never reported as effective without evidence, and the tool
    rejects a result that contradicts an unresolved finding.
  - HIPAA implementation specifications are marked Required or Addressable.
  - Small-entity exemptions (16 CFR 314.6 and 23 NYCRR 500.19(a)) can be
    declared, and the report changes the testing duties accordingly.
  - The proposed HIPAA Security Rule update is described as proposed, not as
    an obligation.
- **Data exposure and breach notification.** Findings tagged with
  `data_exposed` produce notes on the U.S. regimes they may engage and, for
  Critical or High findings, the notification deadlines of the declared
  regulations.
- **Not a legal opinion.** The tool never infers that a regulation applies.
  Citations carry a review date (`CATALOG_REVIEWED`); check them against the
  linked sources before use.
- **Two output formats** from the same input: Markdown (fast to review /
  diff / paste into a wiki) and Word (client-ready deliverable), sharing
  the same executive summary and regulatory text so they never drift
  apart.
- **Findings are auto-sorted by severity** in both the summary table and
  the detailed section — highest risk first, every time.
- **Executive summary is generated from the actual severity counts**, not
  a static template string — it won't silently claim "no critical issues"
  when there are critical issues.
- Small, dependency-light codebase (`PyYAML` + `python-docx`) with unit
  tests covering the CVSS formula against known reference vectors and the
  regulatory logic.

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
  regulations: [hipaa]                      # optional: hipaa, glba, nydfs
  regulations_basis: "Client confirmed..."  # who determined applicability
  exemptions: []                            # optional: glba, nydfs

controls_tested:                            # optional, include tests that passed
  - control: authentication
    test: "..."
    result: effective                       # effective, partially_effective, ineffective, not_tested
    evidence: "..."                         # required when effective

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
    data_exposed: [pii, credentials]          # optional
    controls: [access_control]                # optional, controls this finding affects
```

`data_exposed` accepts: `pii`, `credentials`, `financial`, `health`,
`biometric`, `children`, `location`.

`controls` and `controls_tested.control` accept: `access_control`,
`authentication`, `session_management`, `encryption_at_rest`,
`encryption_in_transit`, `integrity`, `logging_monitoring`,
`malware_protection`, `vulnerability_management`, `secure_development`,
`asset_inventory`, `change_management`, `incident_response`,
`backup_recovery`.

**Upgrading:** `jurisdictions` and the LGPD and GDPR notes were removed. A file
that still uses `jurisdictions` stops with an error pointing to `regulations`.

## Running the tests

```bash
pip install -r requirements.txt pytest
python -m pytest tests/ -v
```
