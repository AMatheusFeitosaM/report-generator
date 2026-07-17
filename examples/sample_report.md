# Penetration Test Report — External & Internal Network Penetration Test

**Client:** Acme Corp  
**Tester:** Antônio Matheus Feitosa Monteiro (Penetration Tester, OSCP)  
**Engagement window:** 2026-06-15 to 2026-06-26  
**Report date:** 2026-07-01

## 1. Executive Summary

During the engagement conducted between 2026-06-15 and 2026-06-26, 3 finding(s) were identified against the scope described below, including 1 Critical, 1 High, 1 Medium.

Severity breakdown: Critical: 1 · High: 1 · Medium: 1

## 2. Scope

- External: 203.0.113.0/24
- Internal: 172.16.5.0/24 (INLANEFREIGHT.LOCAL domain)
- Web application: https://portal.acme-corp.example

## 3. Methodology

Assessment conducted per a PTES-aligned methodology: reconnaissance, scanning and enumeration, exploitation, post-exploitation and lateral movement, and reporting. Active Directory attack paths were evaluated using BloodHound; the web application was tested per the OWASP Testing Guide.


## 4. Findings Summary

| ID | Title | Severity | CVSS | Status |
|----|-------|----------|------|--------|
| F-01 | Domain Compromise via Kerberoasting and DCSync | Critical | 9.0 | Open |
| F-02 | Unauthenticated Access to Patient Records API | High | 7.5 | Open |
| F-03 | Verbose Error Messages Disclose Internal Framework Version | Medium | 5.3 | Open |

## 5. Detailed Findings

### 1.F-01 — Domain Compromise via Kerberoasting and DCSync (Critical, CVSS 9.0)

**Status:** Open
**Affected assets:** DC01.inlanefreight.local
**CVSS vector:** `CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`
**Personal-data categories declared:** pii, credentials, financial

**Description**

A service account with a weak password was kerberoastable and its TGS ticket was cracked offline. The compromised account held DCSync rights, allowing a full NTDS.dit dump and domain compromise.


**Impact**

Full compromise of the Active Directory domain, including the customer database that HR and Finance store on file shares accessible to Domain Users, and the credential store used to authenticate to the billing platform.


**Evidence**

```
$ GetUserSPNs.py inlanefreight.local/asmith:Welcome1 -dc-ip 172.16.5.5 -request
$ hashcat -m 13100 tgs_hashes.txt rockyou.txt
$ secretsdump.py inlanefreight.local/svc_reporting@172.16.5.5 -just-dc-ntlm

```

**Remediation**

Rotate all service account passwords to 25+ character random strings, enforce gMSA where feasible, and restrict DCSync rights (GetChanges/GetChangesAll) to Domain Controllers and Tier-0 accounts only.


**References**

- https://attack.mitre.org/techniques/T1558/003/

### 2.F-02 — Unauthenticated Access to Patient Records API (High, CVSS 7.5)

**Status:** Open
**Affected assets:** https://portal.acme-corp.example/api/v1/records
**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
**Personal-data categories declared:** pii, health

**Description**

The /api/v1/records endpoint returns patient health records for any numeric ID without requiring authentication, enabling sequential enumeration of the entire dataset.


**Impact**

Bulk exfiltration of patient health records, including diagnosis codes and treatment notes, without leaving an authenticated trail.


**Evidence**

```
$ for i in $(seq 1 20); do curl -s https://portal.acme-corp.example/api/v1/records/$i; done

```

**Remediation**

Require authentication and per-record authorization (object-level access control) on every endpoint under /api/v1/records; add rate limiting and anomaly detection for sequential ID access.


**References**

- https://owasp.org/www-project-api-security/

### 3.F-03 — Verbose Error Messages Disclose Internal Framework Version (Medium, CVSS 5.3)

**Status:** Open
**Affected assets:** https://portal.acme-corp.example
**CVSS vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
**Personal-data categories declared:** None

**Description**

Unhandled exceptions return a full stack trace including the framework version and internal file paths.


**Impact**

Minor information disclosure that assists an attacker in fingerprinting the technology stack for further targeted attacks.


**Evidence**

```
$ curl -s "https://portal.acme-corp.example/search?q='" | head -30

```

**Remediation**

Disable debug mode in production and return generic error pages to end users while logging full details server-side only.


**References**

- None provided

## 6. Disclaimer

This report reflects the security posture of the assessed scope during the engagement window stated above. It does not guarantee the absence of vulnerabilities outside the defined scope or those introduced after the assessment date. All CVSS 3.1 base scores were calculated from the vector strings recorded per finding.

## 7. Legal & Regulatory Considerations

The following findings declared exposure of personal-data categories, which may engage the data-protection frameworks below:

- **credentials**: F-01
- **financial**: F-01
- **health**: F-02
- **pii**: F-01, F-02

### Brazil — LGPD (Lei nº 13.709/2018)

- Access credentials are not personal data per se, but their compromise creates a pathway to unauthorized processing of personal data, engaging the security duty of Art. 46.
- Financial data is personal data under LGPD and is frequently used for credit scoring / profiling, an activity the ANPD has flagged for heightened scrutiny.
- Health data is expressly listed as sensitive personal data ('dado pessoal sensível', Art. 5º, II), triggering the reinforced legal bases and safeguards of Art. 11.
- Falls within LGPD's general definition of personal data ('dado pessoal', Art. 5º, I, Lei 13.709/2018).

### European Union — GDPR (Regulation (EU) 2016/679)

- Credential compromise implicates the integrity/confidentiality principle of Art. 5(1)(f) and the security-of-processing duty of Art. 32.
- Financial data is personal data under GDPR; profiling based on it may also engage Art. 22 depending on how it is used.
- Health data is a special category of personal data under Art. 9(1), processed only under the narrow exceptions of Art. 9(2).
- Falls within the GDPR definition of personal data (Art. 4(1), Regulation (EU) 2016/679).

### United States — sectoral & state-level framework

- Most state breach-notification statutes explicitly include compromised login credentials (username/email + password or security question) as notice-triggering data elements.
- If the client is a financial institution or handles financial data on one's behalf, the GLBA Safeguards Rule is likely relevant; payment card data separately falls under PCI DSS contractual obligations rather than a statute.
- If the client is a HIPAA covered entity or business associate, the HIPAA Security Rule and Breach Notification Rule are likely relevant.
- All 50 states have breach-notification statutes covering PII; depending on the client's footprint and revenue, the CCPA/CPRA (California) may also apply.

> **Possible notification duty.** One or more Critical/High findings in this engagement expose a declared personal-data category. If any of these conditions were found to exist in production (rather than in the tested environment), the client's legal/compliance team should assess whether a reportable incident occurred and, if so, run the applicable notification clock: LGPD requires communication to the ANPD and data subjects within a reasonable time (Art. 48); GDPR requires notification to the supervisory authority within 72 hours of becoming aware, where feasible (Art. 33), plus notice to data subjects for high-risk cases (Art. 34); most US state statutes require notice 'without unreasonable delay', with several states imposing fixed outer-bound deadlines (e.g. 30-45 days).

*This section identifies potential relevance of data-protection frameworks based on the personal-data categories declared for each finding; it is generated from the engagement's technical findings and is not a legal opinion, a determination that any law was violated, or a substitute for review by qualified counsel in each jurisdiction where the client operates or holds data subjects.*
