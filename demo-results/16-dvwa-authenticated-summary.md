# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-27T13:05:41Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 2 | Potential findings: 10 | Observations: 48 | Negative controls: 5 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 2 source-confirmed findings, 10 potential findings, 48 observations, 5 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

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
| potential:6 | Possible PHP error disclosure | potential | low | Not established | Not scored |
| potential:7 | Possible PHP error disclosure | potential | low | Not established | Not scored |
| potential:8 | Possible PHP error disclosure | potential | low | Not established | Not scored |
| potential:9 | Possible PHP error disclosure | potential | low | Not established | Not scored |
| potential:10 | PHP technology disclosure via workflow | potential | info | Not established | Not scored |
| potential:11 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |
| potential:12 | Reflected input (XSS requires further verification) | potential | info | Not established | Not scored |

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

### confirmed:1 — Exposed PHP configuration page

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** 4.3 (v3.1); CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N; source: scanner:conditional-evidence-profile; observed: HTTP 200 returned a phpinfo page with PHP version and configuration markers; information exposure verified; assumed metrics: AV:N (reachable URL does not prove public reachability); AC:L (repeatability outside test not proven); PR:L (authenticated test does not establish required privileges); UI:N (interaction model assumed); S:U (scope assumed); C:L (sensitivity/impact assumed)

**Verified bounded effect:** PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated

**Broader exploitability:** not_established beyond the authorized bounded test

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

**Broader exploitability:** not_established beyond the authorized bounded test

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

### potential:6 — Possible PHP error disclosure

**Classification:** potential | **Severity:** low | **Risk:** provisional_low | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/README.ko.md

**Evidence:** Response resembles a PHP runtime error and references PHP

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### potential:7 — Possible PHP error disclosure

**Classification:** potential | **Severity:** low | **Risk:** provisional_low | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/README.fa.md

**Evidence:** Response resembles a PHP runtime error and references PHP

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### potential:8 — Possible PHP error disclosure

**Classification:** potential | **Severity:** low | **Risk:** provisional_low | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/README.vi.md

**Evidence:** Response resembles a PHP runtime error and references PHP

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### potential:9 — Possible PHP error disclosure

**Classification:** potential | **Severity:** low | **Risk:** provisional_low | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/README.it.md

**Evidence:** Response resembles a PHP runtime error and references PHP

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### potential:10 — PHP technology disclosure via workflow

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** Workflow matched: detected

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable unnecessary expose_php headers in production

**Limitations:** PHP technology revealed through HTTP header

### potential:11 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://192.168.28.130/dvwa/vulnerabilities/xss_r/

**Evidence:** Benign marker reflected in HTML response for GET parameter "name"; inert HTML metacharacters returned without escaping; context and XSS execution unverified

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Apply context-appropriate output encoding and review the reflection context.

**Limitations:** Untrusted input is returned in a response. Markup escaping observations alone do not establish executable XSS.

### potential:12 — Reflected input (XSS requires further verification)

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
| 16-dvwa-authenticated.json | Not specified | Exposed PHP configuration page | confirmed | confirmed:1 |
| 16-dvwa-authenticated.json | Not specified | Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | confirmed:2 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime advisory CVE-2026-109618 | potential | potential:3 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime advisory CVE-2026-109619 | potential | potential:4 |
| 16-dvwa-authenticated.json | Not specified | Possible PHP error disclosure | potential, potential, potential, potential, potential | potential:5, potential:6, potential:7, potential:8, potential:9 |
| 16-dvwa-authenticated.json | Not specified | PHP technology disclosure via workflow | potential | potential:10 |
| 16-dvwa-authenticated.json | Not specified | Reflected input (XSS requires further verification) | potential, potential | potential:11, potential:12 |
| 16-dvwa-authenticated.json | Not specified | PHP version reconciliation | observed | observation:13 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime disclosure | observed | observation:14 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: memory_limit | observed | observation:15 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: file_uploads | observed | observation:16 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: post_max_size | observed | observation:17 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:18 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:19 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:20 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:21 |
| 16-dvwa-authenticated.json | Not specified | PHP configuration: display_errors | observed | observation:22 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime review: Memory policy | observed | observation:23 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime review: Multipart and upload policy | observed | observation:24 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime review: Session upload policy | observed | observation:25 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime review: CGI configuration policy | not_assessed | observation:26 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory catalog freshness | observed | observation:27 |
| 16-dvwa-authenticated.json | Not specified | PHP runtime advisory CVE-2026-129481 | advisory_review | observation:28 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:29 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:30 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:31 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:32 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:33 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:34 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:35 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:36 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:37 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:38 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:39 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:40 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:41 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:42 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:43 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:44 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:45 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:46 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:47 |
| 16-dvwa-authenticated.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:48 |
| 16-dvwa-authenticated.json | Not specified | Upload form metadata review | observed | observation:49 |
| 16-dvwa-authenticated.json | Not specified | Bounded SQL boolean compatibility observation | observed, observed | observation:50, observation:51 |
| 16-dvwa-authenticated.json | Not specified | PHP2Shell memory cleanup upstream version exposure | observed | observation:52 |
| 16-dvwa-authenticated.json | Not specified | PHP2Shell stale request state upstream version exposure | observed | observation:53 |
| 16-dvwa-authenticated.json | Not specified | Parameter assessment | observed, observed, observed, inconclusive, observed, not_observed, not_observed, not_observed, not_observed | observation:54, observation:55, observation:58, observation:59, observation:60, negative_control:62, negative_control:63, negative_control:64, negative_control:65 |
| 16-dvwa-authenticated.json | Not specified | SQL injection | skipped, not_observed | observation:56, negative_control:61 |
| 16-dvwa-authenticated.json | Not specified | Controlled PHP deserialization | inconclusive | observation:57 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Exposed PHP configuration page | medium | Remove or restrict access to phpinfo pages in deployed environments. |
| confirmed:2 | 1 — Address confirmed finding | Bounded command interpretation in explicitly authorized DVWA Low lab | medium | Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation. |
| potential:3 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109618 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109619 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:5 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:6 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:7 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:8 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:9 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:10 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:11 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |
| potential:12 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| 16-dvwa-authenticated.json | dvwa-sql-blind-status | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| 16-dvwa-authenticated.json | dvwa-sql-region | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| 16-dvwa-authenticated.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| 16-dvwa-authenticated.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| 16-dvwa-authenticated.json | generic-sql-get | inconclusive | some inputs assessed without a finding, but other inputs skipped; no complete negative conclusion | 0 | 2 |
| 16-dvwa-authenticated.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| 16-dvwa-authenticated.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| 16-dvwa-authenticated.json | php-controlled-command-vulnerable | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| 16-dvwa-authenticated.json | php-controlled-deserialization-vulnerable | inconclusive | at least one parameter assessment inconclusive | 0 | 1 |
| 16-dvwa-authenticated.json | php-header-workflow | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 0 |
| 16-dvwa-authenticated.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| 16-dvwa-authenticated.json | php-session-shutdown-uaf-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| 16-dvwa-authenticated.json | php2shell-memory-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| 16-dvwa-authenticated.json | php2shell-stale-state-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| 16-dvwa-authenticated.json | phpinfo-workflow | assessed_no_finding | workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ | 0 | 1 |
| 16-dvwa-authenticated.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| 16-dvwa-authenticated.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| 16-dvwa-authenticated.json | r3-generic-upload-policy-bounded | not_assessed | R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file | 0 | 0 |
| 16-dvwa-authenticated.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| 16-dvwa-authenticated.json | r3-upload-form-surface | applicability_observed | read-only form surface identified; no vulnerability or exploitability assessment performed | 0 | 1 |
| 16-dvwa-authenticated.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| 16-dvwa-authenticated.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| 16-dvwa-authenticated.json | r5-dvwa-command-bounded | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| 16-dvwa-authenticated.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| 16-dvwa-authenticated.json | r8-controlled-authorization | not_assessed | requires explicit R8 authorization fixture approval | 0 | 0 |
| 16-dvwa-authenticated.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| 16-dvwa-authenticated.json | r8-session-access-evidence | not_assessed | no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session | 0 | 0 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | Not specified | Not specified | login-page-observed-with-cookie |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| 16-dvwa-authenticated.json | f42191e8a538499ddea9b3f86875fdf10f5a5e2b5704aeacf769ec89897faf50 |

| Source | Negative control rows |
|---|---|
| 16-dvwa-authenticated.json | 5 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | 6 | 11 | 12 | 2 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-129481 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | critical / low | applicability_review_required | No defined upstream fixed-version rule for PHP branch 8.2; vendor and EOL status require separate investigation;  | https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| CVE-2026-17543 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | http://192.168.28.130/dvwa/phpinfo.php | 16-dvwa-authenticated.json | medium | deployment_and_business_impact, broader_exploitability_not_demonstrated, cvss_scenario_assumptions_and_impact |
| confirmed:2 | Bounded command interpretation in explicitly authorized DVWA Low lab | http://192.168.28.130/dvwa/vulnerabilities/exec/ | 16-dvwa-authenticated.json | medium | deployment_and_business_impact, broader_exploitability_not_demonstrated, cvss_scenario_assumptions_and_impact |
| potential:3 | PHP runtime advisory CVE-2026-109618 | http://192.168.28.130/dvwa/ | 16-dvwa-authenticated.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:4 | PHP runtime advisory CVE-2026-109619 | http://192.168.28.130/dvwa/ | 16-dvwa-authenticated.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:5 | Possible PHP error disclosure | http://192.168.28.130/dvwa/instructions.php | 16-dvwa-authenticated.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:6 | Possible PHP error disclosure | http://192.168.28.130/dvwa/README.ko.md | 16-dvwa-authenticated.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:7 | Possible PHP error disclosure | http://192.168.28.130/dvwa/README.fa.md | 16-dvwa-authenticated.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:8 | Possible PHP error disclosure | http://192.168.28.130/dvwa/README.vi.md | 16-dvwa-authenticated.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:9 | Possible PHP error disclosure | http://192.168.28.130/dvwa/README.it.md | 16-dvwa-authenticated.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:10 | PHP technology disclosure via workflow | http://192.168.28.130/dvwa/ | 16-dvwa-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:11 | Reflected input (XSS requires further verification) | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | 16-dvwa-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:12 | Reflected input (XSS requires further verification) | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php | 16-dvwa-authenticated.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Exposed PHP configuration page | confirmed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/phpinfo.php | HTTP 200 HTML response includes PHP Version and phpinfo-specific markers | Not specified |
| Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/exec/ | Workflow matched: verified | Not specified |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-109618 | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| Possible PHP error disclosure | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/instructions.php | Response resembles a PHP runtime error and references PHP | Not specified |
| Possible PHP error disclosure | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/README.ko.md | Response resembles a PHP runtime error and references PHP | Not specified |
| Possible PHP error disclosure | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/README.fa.md | Response resembles a PHP runtime error and references PHP | Not specified |
| Possible PHP error disclosure | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/README.vi.md | Response resembles a PHP runtime error and references PHP | Not specified |
| Possible PHP error disclosure | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/README.it.md | Response resembles a PHP runtime error and references PHP | Not specified |
| PHP technology disclosure via workflow | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | Workflow matched: detected | Not specified |
| Reflected input (XSS requires further verification) | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | Benign marker reflected in HTML response for GET parameter "name"; inert HTML metacharacters returned without escaping; context and XSS execution unverified | Not specified |
| Reflected input (XSS requires further verification) | potential | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php | Benign marker reflected in HTML response for GET parameter "page"; HTML metacharacters appear escaped; XSS execution not established | Not specified |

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
| PHP advisory catalog freshness | observed | Not specified | http://192.168.28.130/dvwa/ | Source snapshot: curated=3; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-27T13:05:10Z | not_established |
| PHP runtime advisory CVE-2026-129481 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: No defined upstream fixed-version rule for PHP branch 8.2; vendor and EOL status require separate investigation; source confidence=low; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| Upload form metadata review | observed | Not specified | http://192.168.28.130/dvwa/vulnerabilities/upload/ | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| Bounded SQL boolean compatibility observation | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/ | Repeatable GET boolean differential observed on parameter "id" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| Bounded SQL boolean compatibility observation | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/ | Repeatable GET boolean differential observed on parameter "id" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| PHP2Shell memory cleanup upstream version exposure | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | Advisory CVE-2026-109618: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| PHP2Shell stale request state upstream version exposure | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/ | Advisory CVE-2026-109619: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| Parameter assessment | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/?id=1 | repeatable configured HTTP 404 false-branch difference; cause and SQL exploitability unverified | not_established |
| Parameter assessment | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/?id=1 | repeatable application-result differential; exploitability not confirmed | not_established |
| SQL injection | skipped | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/brute/?username=1 | safety filter | Not specified |
| Controlled PHP deserialization | inconclusive | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/deser-vulnerable.php | fixed deserialization controls returned unexpected status or failed independent marker validation | Not specified |
| Parameter assessment | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | inert HTML metacharacters returned without escaping; context and XSS execution unverified | not_established |
| Parameter assessment | inconclusive | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/open_redirect/source/low.php?redirect=info.php?id=1 | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=file1.php | HTML metacharacters appear escaped; XSS execution not established | not_established |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | not_observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/?name=1 | true and false controls produced equivalent responses | Not specified |
| Parameter assessment | not_observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/phpinfo.php | anonymous request redirected; public PHPinfo exposure not demonstrated | Not specified |
| Parameter assessment | not_observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/ | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/ | benign marker not reflected in an eligible HTML response | Not specified |
| Parameter assessment | not_observed | 16-dvwa-authenticated.json | http://192.168.28.130/dvwa/instructions.php?doc=PDF | benign marker not reflected in an eligible HTML response | Not specified |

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
| potential:6 | Possible PHP error disclosure | low | provisional_low | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable detailed error display in production and log diagnostics privately. |
| potential:7 | Possible PHP error disclosure | low | provisional_low | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable detailed error display in production and log diagnostics privately. |
| potential:8 | Possible PHP error disclosure | low | provisional_low | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable detailed error display in production and log diagnostics privately. |
| potential:9 | Possible PHP error disclosure | low | provisional_low | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable detailed error display in production and log diagnostics privately. |
| potential:10 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:11 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| potential:12 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| observation:13 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:14 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:15 | PHP configuration: memory_limit | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:16 | PHP configuration: file_uploads | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:17 | PHP configuration: post_max_size | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:18 | PHP configuration: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:19 | PHP configuration: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:20 | PHP configuration: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:21 | PHP configuration: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:22 | PHP configuration: display_errors | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:23 | PHP runtime review: Memory policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review resource limits and vendor security updates with the administrator. |
| observation:24 | PHP runtime review: Multipart and upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review upload size and content policies; validate using approved benign fixtures. |
| observation:25 | PHP runtime review: Session upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review session cleanup and isolation configuration with the administrator. |
| observation:26 | PHP runtime review: CGI configuration policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review deployment configuration and vendor security guidance. |
| observation:27 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:28 | PHP runtime advisory CVE-2026-129481 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| observation:29 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:42 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:43 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:44 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:45 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:46 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:47 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:48 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:49 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:50 | Bounded SQL boolean compatibility observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review database query parameterization and verify independently. |
| observation:51 | Bounded SQL boolean compatibility observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review database query parameterization and verify independently. |
| observation:52 | PHP2Shell memory cleanup upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:53 | PHP2Shell stale request state upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:54 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:55 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:56 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:57 | Controlled PHP deserialization | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:58 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:59 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:60 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:61 | SQL injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:62 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:63 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:64 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:65 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
