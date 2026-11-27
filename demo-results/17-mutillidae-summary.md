# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-27T13:16:06Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 2 | Potential findings: 6 | Observations: 32 | Negative controls: 5 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 2 source-confirmed findings, 6 potential findings, 32 observations, 5 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.

### Findings summary

| ID | Finding | Status | Severity | Exploitability | CVSS |
|---|---|---|---|---|---|
| confirmed:1 | PHP diagnostic internal path disclosure | confirmed | low | Bounded effect verified | 4.3 (v3.1)† |
| confirmed:2 | Public PHP configuration information disclosure | confirmed | medium | Not established | Not scored |
| potential:3 | PHP runtime advisory CVE-2026-109618 | potential | critical | Not established | 9.2 (v4.0) |
| potential:4 | PHP runtime advisory CVE-2026-109619 | potential | critical | Not established | 9.2 (v4.0) |
| potential:5 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |
| potential:6 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |
| potential:7 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |
| potential:8 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

### confirmed:1 — PHP diagnostic internal path disclosure

**Classification:** confirmed | **Severity:** low | **Risk:** low | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** 4.3 (v3.1); CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N; source: scanner:conditional-evidence-profile; observed: PHP diagnostic revealed an internal server-side file path and line number; no file contents or credentials retained; assumed metrics: AV:N (network scope not proven); AC:L (repeatability assumed); PR:L (test authentication assumed); UI:N and S:U (interaction/scope assumed); C:L (security impact of path disclosure assumed)

**Verified bounded effect:** PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated

**Broader exploitability:** not_established beyond the authorized bounded test

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://192.168.28.130/mutillidae/index.php?page=pen-test-tool-lookup.php

**Evidence:** PHP diagnostic exposed an absolute internal PHP file path and line number (values redacted)

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated; broader impact not established

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### confirmed:2 — Public PHP configuration information disclosure

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/mutillidae/phpinfo.php

**Evidence:** Anonymous GET returned HTTP 200 HTML with PHPinfo-specific structural markers; public information disclosure verified, not code execution

**Exploitability detail:** not_established

**Risk explanation:** Source-confirmed finding and reported severity; exploitability is not established. Scope, business impact and risk require review.

**Impact scope:** Not established beyond source evidence

**Remediation:** Remove phpinfo pages from deployed environments or restrict access.

**Limitations:** A PHP configuration page can disclose runtime configuration to an unauthenticated HTTP client.

### potential:3 — PHP runtime advisory CVE-2026-109618

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: https://nvd.nist.gov/vuln/detail/CVE-2026-109618; observed: ; assumed metrics: 

**Endpoint:** http://192.168.28.130/mutillidae/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:4 — PHP runtime advisory CVE-2026-109619

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: https://nvd.nist.gov/vuln/detail/CVE-2026-109619; observed: ; assumed metrics: 

**Endpoint:** http://192.168.28.130/mutillidae/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:5 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/mutillidae/includes/pop-up-help-context-generator.php?pagename=C:\xampp\htdocs\mutillidae/page-not-found.php

**Evidence:** Benign marker reflected in HTML response for GET parameter "pagename"; inert HTML metacharacters returned without escaping; context and XSS execution unverified

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Apply context-appropriate output encoding and review the reflection context.

**Limitations:** Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.

### potential:6 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&amp;PathToDocument=robots.txt

**Evidence:** Benign marker reflected in HTML response for GET parameter "PathToDocument"; benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Apply context-appropriate output encoding and review the reflection context.

**Limitations:** Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.

### potential:7 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/mutillidae/index.php?page=password-generator.php&amp;username=admin

**Evidence:** Benign marker reflected in HTML response for GET parameter "username"; benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Apply context-appropriate output encoding and review the reflection context.

**Limitations:** Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.

### potential:8 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/mutillidae/index.php?page=styling-frame.php&amp;page-to-frame=styling.php%3Fpage-title%3DStyling+with+Mutillidae

**Evidence:** Benign marker reflected in HTML response for GET parameter "page-to-frame"; benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Apply context-appropriate output encoding and review the reflection context.

**Limitations:** Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.

## Technical appendix — supporting observations, controls and tests

The sections below are supporting assessment details, not additional vulnerabilities.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| 17-mutillidae-authenticated.json | Not specified | PHP diagnostic internal path disclosure | confirmed | confirmed:1 |
| 17-mutillidae-authenticated.json | Not specified | Public PHP configuration information disclosure | confirmed | confirmed:2 |
| 17-mutillidae-authenticated.json | Not specified | PHP runtime advisory CVE-2026-109618 | potential | potential:3 |
| 17-mutillidae-authenticated.json | Not specified | PHP runtime advisory CVE-2026-109619 | potential | potential:4 |
| 17-mutillidae-authenticated.json | Not specified | Reflected input (XSS requires further verification) | potential, potential, potential, potential | potential:5, potential:6, potential:7, potential:8 |
| 17-mutillidae-authenticated.json | Not specified | PHP version reconciliation | observed | observation:9 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory catalog freshness | observed | observation:10 |
| 17-mutillidae-authenticated.json | Not specified | PHP runtime advisory CVE-2026-129481 | advisory_review | observation:11 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:12 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:13 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:14 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:15 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:16 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:17 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:18 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:19 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:20 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:21 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:22 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:23 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:24 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:25 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:26 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:27 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:28 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:29 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:30 |
| 17-mutillidae-authenticated.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:31 |
| 17-mutillidae-authenticated.json | Not specified | PHP2Shell memory cleanup upstream version exposure | observed | observation:32 |
| 17-mutillidae-authenticated.json | Not specified | PHP2Shell stale request state upstream version exposure | observed | observation:33 |
| 17-mutillidae-authenticated.json | Not specified | SQL injection | not_assessed | observation:34 |
| 17-mutillidae-authenticated.json | Not specified | Controlled PHP deserialization | inconclusive | observation:35 |
| 17-mutillidae-authenticated.json | Not specified | Parameter assessment | observed, observed, observed, observed, inconclusive, not_observed, not_observed, not_observed, not_observed, not_observed | observation:36, observation:37, observation:38, observation:39, observation:40, negative_control:41, negative_control:42, negative_control:43, negative_control:44, negative_control:45 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:2 | 1 — Address confirmed finding | Public PHP configuration information disclosure | medium | Remove phpinfo pages from deployed environments or restrict access. |
| confirmed:1 | 1 — Address confirmed finding | PHP diagnostic internal path disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:3 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109618 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109619 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:5 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |
| potential:6 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |
| potential:7 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |
| potential:8 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| 17-mutillidae-authenticated.json | dvwa-sql-blind-status | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| 17-mutillidae-authenticated.json | dvwa-sql-region | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| 17-mutillidae-authenticated.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| 17-mutillidae-authenticated.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| 17-mutillidae-authenticated.json | generic-sql-get | not_assessed | required GET form context unavailable for eligible candidates | 0 | 1 |
| 17-mutillidae-authenticated.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| 17-mutillidae-authenticated.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| 17-mutillidae-authenticated.json | php-controlled-command-vulnerable | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| 17-mutillidae-authenticated.json | php-controlled-deserialization-vulnerable | inconclusive | at least one parameter assessment inconclusive | 0 | 1 |
| 17-mutillidae-authenticated.json | php-header-workflow | not_assessed | no verified workflow assessment executed | 0 | 0 |
| 17-mutillidae-authenticated.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| 17-mutillidae-authenticated.json | php-session-shutdown-uaf-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| 17-mutillidae-authenticated.json | php2shell-memory-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| 17-mutillidae-authenticated.json | php2shell-stale-state-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| 17-mutillidae-authenticated.json | phpinfo-workflow | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| 17-mutillidae-authenticated.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| 17-mutillidae-authenticated.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| 17-mutillidae-authenticated.json | r3-generic-upload-policy-bounded | not_assessed | R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file | 0 | 0 |
| 17-mutillidae-authenticated.json | r3-mutillidae-upload-bounded | not_assessed | explicit VULNORA_R3_UPLOAD_APPROVED=YES required for two inert file submissions | 0 | 0 |
| 17-mutillidae-authenticated.json | r3-upload-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| 17-mutillidae-authenticated.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| 17-mutillidae-authenticated.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| 17-mutillidae-authenticated.json | r5-dvwa-command-bounded | not_assessed | requires -authorize-lab -active -scope path and a private HTTP /dvwa/ root | 0 | 0 |
| 17-mutillidae-authenticated.json | r8-authentication-form-surface | applicability_observed | read-only form surface identified; no vulnerability or exploitability assessment performed | 0 | 4 |
| 17-mutillidae-authenticated.json | r8-controlled-authorization | not_assessed | requires explicit R8 authorization fixture approval | 0 | 0 |
| 17-mutillidae-authenticated.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| 17-mutillidae-authenticated.json | r8-session-access-evidence | applicability_observed | verified cookie-dependent protected-resource access; no authentication vulnerability demonstrated | 0 | 1 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | Not specified | Not specified | authenticated_verified_with_credentials |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| 17-mutillidae-authenticated.json | 573b96fefdbaee3b0bcc82f1b1fd349cc845ce6a0238e75d2e1e992d46bf7510 |

| Source | Negative control rows |
|---|---|
| 17-mutillidae-authenticated.json | 5 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | 1 | 10 | 14 | 4 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-129481 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | critical / low | applicability_review_required | No defined upstream fixed-version rule for PHP branch 8.2; vendor and EOL status require separate investigation;  | https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| CVE-2026-17543 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| confirmed:1 | PHP diagnostic internal path disclosure | http://192.168.28.130/mutillidae/index.php?page=pen-test-tool-lookup.php | 17-mutillidae-authenticated.json | low | deployment_and_business_impact, broader_exploitability_not_demonstrated, cvss_scenario_assumptions_and_impact |
| confirmed:2 | Public PHP configuration information disclosure | http://192.168.28.130/mutillidae/phpinfo.php | 17-mutillidae-authenticated.json | medium | deployment_and_business_impact, effect_evidence, impact_scope |
| potential:3 | PHP runtime advisory CVE-2026-109618 | http://192.168.28.130/mutillidae/ | 17-mutillidae-authenticated.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:4 | PHP runtime advisory CVE-2026-109619 | http://192.168.28.130/mutillidae/ | 17-mutillidae-authenticated.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:5 | Reflected input (XSS requires further verification) | http://192.168.28.130/mutillidae/includes/pop-up-help-context-generator.php?pagename=C:\xampp\htdocs\mutillidae/page-not-found.php | 17-mutillidae-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:6 | Reflected input (XSS requires further verification) | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&amp;PathToDocument=robots.txt | 17-mutillidae-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:7 | Reflected input (XSS requires further verification) | http://192.168.28.130/mutillidae/index.php?page=password-generator.php&amp;username=admin | 17-mutillidae-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:8 | Reflected input (XSS requires further verification) | http://192.168.28.130/mutillidae/index.php?page=styling-frame.php&amp;page-to-frame=styling.php%3Fpage-title%3DStyling+with+Mutillidae | 17-mutillidae-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP diagnostic internal path disclosure | confirmed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=pen-test-tool-lookup.php | PHP diagnostic exposed an absolute internal PHP file path and line number (values redacted) | Not specified |
| Public PHP configuration information disclosure | confirmed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/phpinfo.php | Anonymous GET returned HTTP 200 HTML with PHPinfo-specific structural markers; public information disclosure verified, not code execution | Not specified |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-109618 | potential | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | potential | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| Reflected input (XSS requires further verification) | potential | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/includes/pop-up-help-context-generator.php?pagename=C:\xampp\htdocs\mutillidae/page-not-found.php | Benign marker reflected in HTML response for GET parameter "pagename"; inert HTML metacharacters returned without escaping; context and XSS execution unverified | Not specified |
| Reflected input (XSS requires further verification) | potential | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&amp;PathToDocument=robots.txt | Benign marker reflected in HTML response for GET parameter "PathToDocument"; benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established | Not specified |
| Reflected input (XSS requires further verification) | potential | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=password-generator.php&amp;username=admin | Benign marker reflected in HTML response for GET parameter "username"; benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established | Not specified |
| Reflected input (XSS requires further verification) | potential | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=styling-frame.php&amp;page-to-frame=styling.php%3Fpage-title%3DStyling+with+Mutillidae | Benign marker reflected in HTML response for GET parameter "page-to-frame"; benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://192.168.28.130/mutillidae/ | 8.2.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://192.168.28.130/mutillidae/ | Source snapshot: curated=3; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-27T13:15:40Z | not_established |
| PHP runtime advisory CVE-2026-129481 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: No defined upstream fixed-version rule for PHP branch 8.2; vendor and EOL status require separate investigation; source confidence=low; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| PHP2Shell memory cleanup upstream version exposure | observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | Advisory CVE-2026-109618: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| PHP2Shell stale request state upstream version exposure | observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/ | Advisory CVE-2026-109619: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| SQL injection | not_assessed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=password-generator.php&amp;username=admin | required GET form context unavailable; see form_context_limitations | Not specified |
| Controlled PHP deserialization | inconclusive | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/deser-vulnerable.php | fixed deserialization controls returned unexpected status or failed independent marker validation | Not specified |
| Parameter assessment | observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/includes/pop-up-help-context-generator.php?pagename=C:\xampp\htdocs\mutillidae/page-not-found.php | inert HTML metacharacters returned without escaping; context and XSS execution unverified | not_established |
| Parameter assessment | observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&amp;PathToDocument=robots.txt | benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established | not_established |
| Parameter assessment | observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=password-generator.php&amp;username=admin | benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established | not_established |
| Parameter assessment | observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=styling-frame.php&amp;page-to-frame=styling.php%3Fpage-title%3DStyling+with+Mutillidae | benign marker reflected but HTML context or sanitization is indeterminate; XSS execution not established | not_established |
| Parameter assessment | inconclusive | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/webservices/soap/ws-user-account.php?wsdl | request failed or response was not an eligible HTML response | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Parameter assessment | not_observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=edit-account-profile.php&amp;uid=1 | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=home.php&amp;popUpNotificationCode=HPH0 | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=view-user-privilege-level.php&amp;iv=6bc24fc1ab650b25b4114e93a98f1eba | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/?page=add-to-your-blog.php | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | 17-mutillidae-authenticated.json | http://192.168.28.130/mutillidae/index.php?page=./documentation/vulnerabilities.php | benign marker not reflected in an eligible HTML response | Not specified |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | PHP diagnostic internal path disclosure | low | low | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | Not specified | not_established; not_established; Verified bounded behavior: PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated; broader impact not established | Disable detailed error display in production and log diagnostics privately. |
| confirmed:2 | Public PHP configuration information disclosure | medium | medium | source_confirmed; Source classified the finding as confirmed, but no explicit effect was supplied. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Remove phpinfo pages from deployed environments or restrict access. |
| potential:3 | PHP runtime advisory CVE-2026-109618 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | PHP runtime advisory CVE-2026-109619 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:5 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| potential:6 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| potential:7 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| potential:8 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| observation:9 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:10 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:11 | PHP runtime advisory CVE-2026-129481 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| observation:12 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:13 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:14 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:15 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:16 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:17 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:18 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:19 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:20 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:21 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:22 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:23 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:24 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP2Shell memory cleanup upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:33 | PHP2Shell stale request state upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:34 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:35 | Controlled PHP deserialization | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:36 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:37 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:38 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:39 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:40 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:41 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:42 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:43 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:44 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:45 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
