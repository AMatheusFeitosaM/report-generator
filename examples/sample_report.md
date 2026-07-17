# Penetration Test Report

**Client:** Acme Corp
**Project:** External Web Application Penetration Test
**Engagement window:** 2026-07-01 – 2026-07-10
**Report date:** 2026-07-14
**Prepared by:** Antonio Matheus Feitosa Monteiro, Penetration Tester (OSCP)

---

## 1. Executive Summary

This assessment identified **3 finding(s)**, including **1 Critical** severity issue(s) that pose immediate risk and warrant prioritized remediation.

**Severity breakdown:** Critical: 1 · Medium: 2


## 2. Scope

- https://app.acmecorp.example (production web application)
- 10.10.20.0/24 (internal staging network, VPN access provided)

## 3. Methodology

Assessment performed following a black-box to grey-box methodology, aligned with OWASP Testing Guide v4 and PTES. Phases: reconnaissance, enumeration, vulnerability identification, exploitation, and post-exploitation / lateral movement analysis where in-scope.


## 4. Findings Summary

| ID | Title | Severity | CVSS | Status |
|---|---|---|---|---|
| F-01 | SQL Injection in /api/v1/invoices?client_id | Critical | 9.8 | Open |
| F-02 | Broken Access Control - IDOR on invoice download endpoint | Medium | 6.5 | Open |
| F-03 | Missing rate limiting on authentication endpoint | Medium | 5.3 | Open |

## 5. Detailed Findings

### 1. [F-01] SQL Injection in /api/v1/invoices?client_id

| Field | Value |
|---|---|
| **Severity** | Critical |
| **CVSS 3.1 Score** | 9.8 |
| **CVSS Vector** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **Status** | Open |

**Affected assets**
- https://app.acmecorp.example/api/v1/invoices

**Description**

The `client_id` parameter is concatenated directly into a SQL query without parameterization, allowing boolean-based and time-based blind SQL injection. Confirmed via response-time deltas using `SLEEP()` payloads and boolean conditionals (`AND 1=1` vs `AND 1=2`).


**Impact**

Full read access to the underlying database was demonstrated, including the `users` table (containing password hashes) and `invoices` table (containing other clients' billing data), representing a complete breach of data confidentiality and potential regulatory exposure (LGPD/GDPR).


**Evidence**

```
GET /api/v1/invoices?client_id=1 AND SLEEP(5)-- -
Response time: 5.02s (baseline: 0.08s)

GET /api/v1/invoices?client_id=1 UNION SELECT username,password,3,4 FROM users-- -
Response: 200 OK, leaked username/password hash columns

```

**Remediation**

Replace dynamic SQL string concatenation with parameterized queries / prepared statements across all data-access layers. Apply least-privilege to the database service account and enable a WAF rule set as a compensating control while the fix is deployed.


**References**

- https://owasp.org/www-community/attacks/SQL_Injection
- https://cwe.mitre.org/data/definitions/89.html

---

### 2. [F-02] Broken Access Control - IDOR on invoice download endpoint

| Field | Value |
|---|---|
| **Severity** | Medium |
| **CVSS 3.1 Score** | 6.5 |
| **CVSS Vector** | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| **Status** | Open |

**Affected assets**
- https://app.acmecorp.example/invoices/{id}/download

**Description**

Any authenticated user can retrieve any other client's invoice PDF by incrementing the numeric `id` in the download URL. No ownership check is performed server-side.


**Impact**

Exposure of other clients' billing information, including company names, amounts, and line-item descriptions.


**Evidence**

```
Authenticated as user A (client_id=104), requested:
GET /invoices/9981/download -> 200 OK, PDF belongs to client_id=217

```

**Remediation**

Enforce server-side authorization checks confirming the requesting user owns the requested invoice before returning it. Consider switching to non-sequential (UUID) invoice identifiers as defense in depth.


**References**

- https://cwe.mitre.org/data/definitions/639.html

---

### 3. [F-03] Missing rate limiting on authentication endpoint

| Field | Value |
|---|---|
| **Severity** | Medium |
| **CVSS 3.1 Score** | 5.3 |
| **CVSS Vector** | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| **Status** | Open |

**Affected assets**
- https://app.acmecorp.example/api/v1/login

**Description**

The login endpoint does not enforce rate limiting or account lockout, allowing unlimited authentication attempts.


**Impact**

Facilitates credential stuffing and brute-force attacks against user accounts using previously breached credential lists.


**Evidence**

```
1000 requests sent via Hydra in 4m12s, no 429/lockout response
observed; only application-layer "invalid credentials" returned.

```

**Remediation**

Implement rate limiting (e.g. progressive delays) and account lockout / CAPTCHA after a defined threshold of failed attempts. Consider enforcing MFA for all accounts.


**References**

- https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks

---


## 6. Disclaimer

This report reflects the security posture of the assessed scope during the
engagement window stated above. It does not guarantee the absence of
vulnerabilities outside the defined scope or those introduced after the
assessment date. All CVSS 3.1 base scores were calculated from the vector
strings recorded per finding.
