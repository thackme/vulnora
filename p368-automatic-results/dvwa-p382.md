# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-26T16:08:32Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 2 | Potential findings: 6 | Observations: 46 | Negative controls: 5 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 2 source-confirmed findings, 6 potential findings, 46 observations, 5 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.

### Findings summary

| ID | Finding | Status | Severity | Exploitability | CVSS |
|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | confirmed | medium | Bounded effect verified | 4.3 (v3.1)† |
| confirmed:2 | Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | medium | Bounded effect verified | 6.3 (v3.1)† |
| potential:3 | PHP runtime advisory CVE-2026-109618 | potential | critical | Not established | 9.2 (v4.0) |
| potential:4 | PHP runtime advisory CVE-2026-109619 | potential | critical | Not established | 9.2 (v4.0) |
| potential:5 | Possible PHP error disclosure | potential | low | Not established | Not scored |
| potential:6 | PHP technology disclosure via workflow | potential | info | Not established | Not scored |
| potential:7 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |
| potential:8 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

### confirmed:1 — Exposed PHP configuration page

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** 4.3 (v3.1); CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N; source: scanner:conditional-evidence-profile; observed: HTTP 200 returned a phpinfo page with PHP version and configuration markers; information exposure verified; assumed metrics: AV:N (reachable URL does not prove public reachability); AC:L (repeatability outside test not proven); PR:L (authenticated test does not establish required privileges); UI:N (interaction model assumed); S:U (scope assumed); C:L (sensitivity/impact assumed)

**Verified bounded effect:** PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated

**Broader exploitability:** not_established beyond the authorized bounded test.

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://192.168.28.130/dvwa/phpinfo.php

**Evidence:** HTTP 200 HTML response includes PHP Version and phpinfo-specific markers

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated; broader impact not established

**Remediation:** Remove or restrict access to phpinfo pages in deployed environments.

**Limitations:** A phpinfo-style page is accessible within the authorized crawl scope; this verifies exposure, not code execution.

### confirmed:2 — Bounded command interpretation in explicitly authorized DVWA Low lab

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** 6.3 (v3.1); CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L; source: scanner:conditional-evidence-profile; observed: DVWA Low bounded workflow verified shell separator interpretation only; no arbitrary command impact verified; assumed metrics: AV:N, AC:L, PR:L, UI:N, S:U and C:L/I:L/A:L are scenario assumptions; none of confidentiality/integrity/availability impacts were measured

**Verified bounded effect:** Approved DVWA Low workflow verified bounded shell separator interpretation; broader command execution and system access remain unverified

**Broader exploitability:** not_established beyond the authorized bounded test.

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://192.168.28.130/dvwa/vulnerabilities/exec/

**Evidence:** Workflow matched: verified

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: Approved DVWA Low workflow verified bounded shell separator interpretation; broader command execution and system access remain unverified; broader impact not established

**Remediation:** Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation.

**Limitations:** Automatic catalog entry for an opt-in, private DVWA Low fixture. Fixed ping and echo controls only; a positive result demonstrates lab shell separator interpretation, not arbitrary access.

### potential:3 — PHP runtime advisory CVE-2026-109618

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: https://nvd.nist.gov/vuln/detail/CVE-2026-109618; observed: ; assumed metrics: 

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:4 — PHP runtime advisory CVE-2026-109619

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: https://nvd.nist.gov/vuln/detail/CVE-2026-109619; observed: ; assumed metrics: 

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:5 — Possible PHP error disclosure

**Classification:** potential | **Severity:** low | **Risk:** provisional_low | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/instructions.php

**Evidence:** Response resembles a PHP runtime error and references PHP

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### potential:6 — PHP technology disclosure via workflow

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** Workflow matched: detected

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable unnecessary expose_php headers in production

**Limitations:** PHP technology revealed through HTTP header

### potential:7 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/vulnerabilities/xss_r/

**Evidence:** Benign marker reflected in HTML response for GET parameter "name"; inert HTML metacharacters returned without escaping; context and XSS execution unverified

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Apply context-appropriate output encoding and review the reflection context.

**Limitations:** Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.

### potential:8 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php

**Evidence:** Benign marker reflected in HTML response for GET parameter "page"; HTML metacharacters appear escaped; XSS execution not established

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
| dvwa-cvss-new.json | Not specified | Exposed PHP configuration page | confirmed | confirmed:1 |
| dvwa-cvss-new.json | Not specified | Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | confirmed:2 |
| dvwa-cvss-new.json | Not specified | PHP runtime advisory CVE-2026-109618 | potential | potential:3 |
| dvwa-cvss-new.json | Not specified | PHP runtime advisory CVE-2026-109619 | potential | potential:4 |
| dvwa-cvss-new.json | Not specified | Possible PHP error disclosure | potential | potential:5 |
| dvwa-cvss-new.json | Not specified | PHP technology disclosure via workflow | potential | potential:6 |
| dvwa-cvss-new.json | Not specified | Reflected input (XSS requires further verification) | potential, potential | potential:7, potential:8 |
| dvwa-cvss-new.json | Not specified | PHP version reconciliation | observed | observation:9 |
| dvwa-cvss-new.json | Not specified | PHP runtime disclosure | observed | observation:10 |
| dvwa-cvss-new.json | Not specified | PHP configuration: memory_limit | observed | observation:11 |
| dvwa-cvss-new.json | Not specified | PHP configuration: file_uploads | observed | observation:12 |
| dvwa-cvss-new.json | Not specified | PHP configuration: post_max_size | observed | observation:13 |
| dvwa-cvss-new.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:14 |
| dvwa-cvss-new.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:15 |
| dvwa-cvss-new.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:16 |
| dvwa-cvss-new.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:17 |
| dvwa-cvss-new.json | Not specified | PHP configuration: display_errors | observed | observation:18 |
| dvwa-cvss-new.json | Not specified | PHP runtime review: Memory policy | observed | observation:19 |
| dvwa-cvss-new.json | Not specified | PHP runtime review: Multipart and upload policy | observed | observation:20 |
| dvwa-cvss-new.json | Not specified | PHP runtime review: Session upload policy | observed | observation:21 |
| dvwa-cvss-new.json | Not specified | PHP runtime review: CGI configuration policy | not_assessed | observation:22 |
| dvwa-cvss-new.json | Not specified | PHP advisory catalog freshness | observed | observation:23 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:24 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:25 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:26 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:27 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:28 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:29 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:30 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:31 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:32 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:33 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:34 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:35 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:36 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:37 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:38 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:39 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:40 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:41 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:42 |
| dvwa-cvss-new.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:43 |
| dvwa-cvss-new.json | Not specified | Upload form metadata review | observed | observation:44 |
| dvwa-cvss-new.json | Not specified | Bounded SQL boolean compatibility observation | observed, observed | observation:45, observation:46 |
| dvwa-cvss-new.json | Not specified | PHP2Shell memory cleanup upstream version exposure | observed | observation:47 |
| dvwa-cvss-new.json | Not specified | PHP2Shell stale request state upstream version exposure | observed | observation:48 |
| dvwa-cvss-new.json | Not specified | Parameter assessment | observed, observed, observed, inconclusive, observed, not_observed, not_observed, not_observed, not_observed | observation:49, observation:50, observation:52, observation:53, observation:54, negative_control:56, negative_control:57, negative_control:58, negative_control:59 |
| dvwa-cvss-new.json | Not specified | SQL injection | skipped, not_observed | observation:51, negative_control:55 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Exposed PHP configuration page | medium | Remove or restrict access to phpinfo pages in deployed environments. |
| confirmed:2 | 1 — Address confirmed finding | Bounded command interpretation in explicitly authorized DVWA Low lab | medium | Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation. |
| potential:3 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109618 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109619 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:5 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:6 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:7 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |
| potential:8 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| dvwa-cvss-new.json | dvwa-sql-blind-status | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| dvwa-cvss-new.json | dvwa-sql-region | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| dvwa-cvss-new.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| dvwa-cvss-new.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| dvwa-cvss-new.json | generic-sql-get | inconclusive | some inputs assessed without a finding, but other inputs skipped; no complete negative conclusion | 0 | 2 |
| dvwa-cvss-new.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| dvwa-cvss-new.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| dvwa-cvss-new.json | php-header-workflow | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 0 |
| dvwa-cvss-new.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| dvwa-cvss-new.json | php2shell-memory-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| dvwa-cvss-new.json | php2shell-stale-state-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| dvwa-cvss-new.json | phpinfo-workflow | assessed_no_finding | workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ | 0 | 1 |
| dvwa-cvss-new.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| dvwa-cvss-new.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| dvwa-cvss-new.json | r3-generic-upload-policy-bounded | not_assessed | R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file | 0 | 0 |
| dvwa-cvss-new.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| dvwa-cvss-new.json | r3-upload-form-surface | applicability_observed | read-only form surface identified; no vulnerability or exploitability assessment performed | 0 | 1 |
| dvwa-cvss-new.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| dvwa-cvss-new.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| dvwa-cvss-new.json | r5-dvwa-command-bounded | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| dvwa-cvss-new.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| dvwa-cvss-new.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| dvwa-cvss-new.json | r8-session-access-evidence | not_assessed | no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session | 0 | 0 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | Not specified | Not specified | login-page-observed-with-cookie |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| dvwa-cvss-new.json | 7f1de086ac6cb5145a2bc06a2abd3914ce1a0eb074a0c93f963308858964b2a0 |

| Source | Negative control rows |
|---|---|
| dvwa-cvss-new.json | 5 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | 6 | 11 | 11 | 2 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-17543 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | http://192.168.28.130/dvwa/phpinfo.php | dvwa-cvss-new.json | medium | deployment_and_business_impact, effect_evidence |
| confirmed:2 | Bounded command interpretation in explicitly authorized DVWA Low lab | http://192.168.28.130/dvwa/vulnerabilities/exec/ | dvwa-cvss-new.json | medium | deployment_and_business_impact, effect_evidence |
| potential:3 | PHP runtime advisory CVE-2026-109618 | http://192.168.28.130/dvwa/ | dvwa-cvss-new.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:4 | PHP runtime advisory CVE-2026-109619 | http://192.168.28.130/dvwa/ | dvwa-cvss-new.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:5 | Possible PHP error disclosure | http://192.168.28.130/dvwa/instructions.php | dvwa-cvss-new.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:6 | PHP technology disclosure via workflow | http://192.168.28.130/dvwa/ | dvwa-cvss-new.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:7 | Reflected input (XSS requires further verification) | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | dvwa-cvss-new.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:8 | Reflected input (XSS requires further verification) | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php | dvwa-cvss-new.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Exposed PHP configuration page | confirmed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/phpinfo.php | HTTP 200 HTML response includes PHP Version and phpinfo-specific markers | Not specified |
| Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/exec/ | Workflow matched: verified | Not specified |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-109618 | potential | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | potential | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| Possible PHP error disclosure | potential | dvwa-cvss-new.json | http://192.168.28.130/dvwa/instructions.php | Response resembles a PHP runtime error and references PHP | Not specified |
| PHP technology disclosure via workflow | potential | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | Workflow matched: detected | Not specified |
| Reflected input (XSS requires further verification) | potential | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | Benign marker reflected in HTML response for GET parameter "name"; inert HTML metacharacters returned without escaping; context and XSS execution unverified | Not specified |
| Reflected input (XSS requires further verification) | potential | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php | Benign marker reflected in HTML response for GET parameter "page"; HTML metacharacters appear escaped; XSS execution not established | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://192.168.28.130/dvwa/ | 8.2.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP runtime disclosure | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | phpinfo-style response disclosed Server API: apache 2.0 handler; CGI/FastCGI deployment not indicated by disclosed SAPI; other deployments and runtime conditions remain unverified. | not_established |
| PHP configuration: memory_limit | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=512M; master=512M | not_established |
| PHP configuration: file_uploads | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: post_max_size | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=40M; master=40M | not_established |
| PHP configuration: upload_max_filesize | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=40M; master=40M | not_established |
| PHP configuration: session.upload_progress.enabled | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: session.upload_progress.cleanup | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: cgi.force_redirect | not_assessed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Configuration value not established | not_established |
| PHP configuration: display_errors | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP runtime review: Memory policy | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: Multipart and upload policy | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: Session upload policy | observed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: CGI configuration policy | not_assessed | Not specified | http://192.168.28.130/dvwa/phpinfo.php | One or more required configuration disclosures are missing. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://192.168.28.130/dvwa/ | Source snapshot: curated=2; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-26T14:50:54Z | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| Upload form metadata review | observed | Not specified | http://192.168.28.130/dvwa/vulnerabilities/upload/ | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| Bounded SQL boolean compatibility observation | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/ | Repeatable GET boolean differential observed on parameter "id" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| Bounded SQL boolean compatibility observation | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/ | Repeatable GET boolean differential observed on parameter "id" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| PHP2Shell memory cleanup upstream version exposure | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | Advisory CVE-2026-109618: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| PHP2Shell stale request state upstream version exposure | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/ | Advisory CVE-2026-109619: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| Parameter assessment | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/?id=1 | repeatable configured HTTP 404 false-branch difference; cause and SQL exploitability unverified | not_established |
| Parameter assessment | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/?id=1 | repeatable application-result differential; exploitability not confirmed | not_established |
| SQL injection | skipped | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/brute/?username=1 | safety filter | Not specified |
| Parameter assessment | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | inert HTML metacharacters returned without escaping; context and XSS execution unverified | not_established |
| Parameter assessment | inconclusive | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/open_redirect/source/low.php?redirect=info.php?id=1 | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php | HTML metacharacters appear escaped; XSS execution not established | not_established |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | not_observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/?name=1 | true and false controls produced equivalent responses | Not specified |
| Parameter assessment | not_observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/phpinfo.php | anonymous request redirected; public PHPinfo exposure not demonstrated | Not specified |
| Parameter assessment | not_observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/ | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/ | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | dvwa-cvss-new.json | http://192.168.28.130/dvwa/instructions.php?doc=PDF | benign marker not reflected in an eligible HTML response | Not specified |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | medium | medium | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | Not specified | not_established; not_established; Verified bounded behavior: PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated; broader impact not established | Remove or restrict access to phpinfo pages in deployed environments. |
| confirmed:2 | Bounded command interpretation in explicitly authorized DVWA Low lab | medium | medium | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | Not specified | not_established; not_established; Verified bounded behavior: Approved DVWA Low workflow verified bounded shell separator interpretation; broader command execution and system access remain unverified; broader impact not established | Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation. |
| potential:3 | PHP runtime advisory CVE-2026-109618 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | PHP runtime advisory CVE-2026-109619 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:5 | Possible PHP error disclosure | low | provisional_low | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable detailed error display in production and log diagnostics privately. |
| potential:6 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:7 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| potential:8 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| observation:9 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:10 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:11 | PHP configuration: memory_limit | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:12 | PHP configuration: file_uploads | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:13 | PHP configuration: post_max_size | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:14 | PHP configuration: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:15 | PHP configuration: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:16 | PHP configuration: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:17 | PHP configuration: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:18 | PHP configuration: display_errors | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:19 | PHP runtime review: Memory policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review resource limits and vendor security updates with the administrator. |
| observation:20 | PHP runtime review: Multipart and upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review upload size and content policies; validate using approved benign fixtures. |
| observation:21 | PHP runtime review: Session upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review session cleanup and isolation configuration with the administrator. |
| observation:22 | PHP runtime review: CGI configuration policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review deployment configuration and vendor security guidance. |
| observation:23 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:24 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:42 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:43 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:44 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:45 | Bounded SQL boolean compatibility observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review database query parameterization and verify independently. |
| observation:46 | Bounded SQL boolean compatibility observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review database query parameterization and verify independently. |
| observation:47 | PHP2Shell memory cleanup upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:48 | PHP2Shell stale request state upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:49 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:50 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:51 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:52 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:53 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:54 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:55 | SQL injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:56 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:57 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:58 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:59 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
