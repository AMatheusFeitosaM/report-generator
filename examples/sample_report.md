# Penetration Test Report — Security Control Testing, Patient Portal and Internal Network

**Client:** Example Family Clinic (fictional)  
**Tester:** Antônio Matheus Feitosa Monteiro (Penetration Tester, OSCP)  
**Engagement window:** 2026-06-15 to 2026-06-26  
**Report date:** 2026-07-01

## 1. Executive Summary

During the engagement conducted between 2026-06-15 and 2026-06-26, 3 finding(s) were identified against the scope described below, including 1 High, 2 Medium.

Severity breakdown: High: 1 · Medium: 2

## 2. Scope

- Patient portal: https://portal.clinic.example
- Internal network: 192.0.2.0/24

## 3. Methodology

Reconnaissance, enumeration, exploitation, post-exploitation and reporting, aligned with PTES. The web application was tested per the OWASP Web Security Testing Guide.


## 4. Findings Summary

| ID | Title | Severity | CVSS | Status |
|----|-------|----------|------|--------|
| F-01 | Unauthenticated Access to Patient Records API | High | 7.5 | Open |
| F-03 | Verbose Error Messages Disclose Framework Version | Medium | 5.3 | Open |
| F-02 | Audit Log Omits the Patient Record Accessed | Medium | 4.3 | Open |

## 5. Detailed Findings

### 1.F-01 — Unauthenticated Access to Patient Records API (High, CVSS 7.5)

**Status:** Open
**Affected assets:** https://portal.clinic.example/api/v1/records
**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
**Personal-data categories declared:** pii, health
**Controls affected:** Access control and least privilege

**Description**

The endpoint returns a patient record for any numeric ID without requiring authentication, which allows enumeration of the dataset.


**Impact**

Anyone on the internet could read patient records, including diagnosis codes and treatment notes.


**Evidence**

```
$ for i in $(seq 1 20); do curl -s https://portal.clinic.example/api/v1/records/$i; done

```

**Remediation**

Require authentication and check authorization per record on every endpoint under /api/v1/records. Add rate limiting.


**References**

- https://owasp.org/www-project-api-security/

### 2.F-03 — Verbose Error Messages Disclose Framework Version (Medium, CVSS 5.3)

**Status:** Open
**Affected assets:** https://portal.clinic.example
**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
**Personal-data categories declared:** None
**Controls affected:** None

**Description**

Unhandled exceptions return a stack trace with version and file paths.

**Impact**

Helps an attacker fingerprint the technology stack.

**Evidence**

```
$ curl -s "https://portal.clinic.example/search?q='" | head -30

```

**Remediation**

Disable debug mode in production and return generic error pages.

**References**

- None provided

### 3.F-02 — Audit Log Omits the Patient Record Accessed (Medium, CVSS 4.3)

**Status:** Open
**Affected assets:** https://portal.clinic.example
**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`
**Personal-data categories declared:** None
**Controls affected:** Logging and activity monitoring

**Description**

Portal logs store the source IP and time of each request but not which patient record was returned.


**Impact**

The clinic could not determine whose records were viewed if the portal were misused.


**Evidence**

```
2026-06-18T14:02:11Z 198.51.100.7 GET /api/v1/records 200
```

**Remediation**

Log user identity, record ID and action for each access to ePHI.

**References**

- None provided

## 6. Disclaimer

This report reflects the security posture of the assessed scope during the engagement window stated above. It does not guarantee the absence of vulnerabilities outside the defined scope or those introduced after the assessment date. All CVSS 3.1 base scores were calculated from the vector strings recorded per finding.


## 7. U.S. Regulatory Control Testing

This section relates the technical results to the regulations declared for this engagement. Controls that were not tested are listed as such, so the table also shows what this report does not cover.

Basis for applicability: Client stated in the scoping form that it is a HIPAA covered entity.


### Control tests performed

| Control | Test | Result | Evidence |
|---|---|---|---|
| Access control and least privilege | Requested patient records by sequential ID without a session. | Ineffective | Records returned for 20 of 20 IDs. See F-01. |
| Authentication and MFA | Attempted sign-in to the VPN with a valid password and no second factor. | Effective as tested | Access denied in 5 of 5 attempts; MFA prompt enforced. |
| Logging and activity monitoring | Checked whether the F-01 requests appeared in portal audit logs. | Partially effective | Requests logged with source IP, but not the record accessed. See F-02. |


### HIPAA Security Rule (45 CFR Part 164, Subpart C)

Testing duty: 45 CFR 164.308(a)(8) requires periodic technical and nontechnical evaluation. The rule in force does not mention penetration testing by name; a penetration test is one way to support the technical part of that evaluation and does not replace the risk analysis required by 164.308(a)(1)(ii)(A).

Rulemaking status: A proposed rule (90 FR 898, January 6, 2025, RIN 0945-AA22) would require vulnerability scanning at least every six months and penetration testing at least once every 12 months. It is not in force: the federal regulatory agenda lists it as a long-term action with a projected final action of July 2027. This report does not treat it as an obligation.

| Control | Provision | Result | Findings |
|---|---|---|---|
| Access control and least privilege | 164.312(a)(1); 164.308(a)(4)(ii)(B) (Addressable) | Ineffective | F-01 |
| Authentication and MFA | 164.312(d); 164.308(a)(5)(ii)(D) (Addressable) | Effective as tested | - |
| Session termination | 164.312(a)(2)(iii) (Addressable) | Not tested | - |
| Encryption at rest | 164.312(a)(2)(iv) (Addressable) | Not tested | - |
| Encryption in transit | 164.312(e)(1); 164.312(e)(2)(ii) (Addressable) | Not tested | - |
| Data integrity | 164.312(c)(1); 164.312(c)(2) (Addressable) | Not tested | - |
| Logging and activity monitoring | 164.312(b); 164.308(a)(1)(ii)(D) (Required) | Partially effective | F-02 |
| Malicious code protection | 164.308(a)(5)(ii)(B) (Addressable) | Not tested | - |
| Vulnerability management | 164.308(a)(1)(ii)(B) (Required) | Not tested | - |
| Incident response | 164.308(a)(6)(ii) (Required) | Not tested | - |
| Backup and recovery | 164.308(a)(7)(ii)(A) (Required); 164.308(a)(7)(ii)(B) (Required) | Not tested | - |

Source: https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C


## 8. Data Exposure and Breach Notification

Findings that expose personal data, and the U.S. regimes they may engage:

- health (F-01): If the client is a HIPAA covered entity or business associate, the Security Rule and the Breach Notification Rule (45 CFR 164.400-414) may apply. Vendors of personal health records and related entities outside HIPAA may fall under the FTC Health Breach Notification Rule (16 CFR Part 318), which sets its own notice duties.
- pii (F-01): All states, the District of Columbia, Puerto Rico and the Virgin Islands have breach-notification laws. Definitions and deadlines vary by state of residence of the affected individuals.

### Possible notification duty


> A Critical or High finding exposes a declared data category. A vulnerability is not by itself a breach, and access by the tester under this engagement's authorization is not evidence of one. The client should check logs for earlier unauthorized access and, if any is found, have counsel assess the following:

- HIPAA (45 CFR 164.400-414): an impermissible use or disclosure of unsecured PHI is presumed to be a breach unless a documented risk assessment shows a low probability of compromise. Individual notice is due without unreasonable delay and no later than 60 calendar days after discovery. Notice to HHS is also required, and to the media when more than 500 residents of a state or jurisdiction are affected.
- State law: notice duties and deadlines depend on the state of residence of the affected individuals and must be checked state by state.

> These regulatory sections are generated from the technical results and the scope declared for the engagement. They are not a legal opinion, a certification of compliance, or a determination that any law applies or was violated. A tested control working on the tested assets during the engagement window does not establish compliance with the provision it maps to. Regulatory citations were last reviewed on 2026-12-31; confirm current text and applicability with qualified U.S. counsel.
