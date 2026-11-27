# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-27T13:44:45Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 8 | Potential findings: 2 | Observations: 57 | Negative controls: 9 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 8 source-confirmed findings, 2 potential findings, 57 observations, 9 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.

### Findings summary

| ID | Finding | Status | Severity | Exploitability | CVSS |
|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | confirmed | medium | Bounded effect verified | 4.3 (v3.1)† |
| confirmed:2 | PHP diagnostic internal path disclosure | confirmed | low | Bounded effect verified | 4.3 (v3.1)† |
| confirmed:3 | Controlled local file inclusion canary observed | confirmed | medium | Source-described bounded effect | Not scored |
| confirmed:4 | Controlled local file inclusion canary observed | confirmed | medium | Source-described bounded effect | Not scored |
| confirmed:5 | Bounded command interpretation in owned loopback PHP fixture | confirmed | medium | Source-described bounded effect | Not scored |
| confirmed:6 | Controlled PHP object instantiation during deserialization | confirmed | medium | Source-described bounded effect | Not scored |
| confirmed:7 | Controlled PHP upload execution verified | confirmed | medium | Bounded effect verified | Not scored |
| confirmed:8 | Controlled cross-account authorization violation in owned PHP fixture | confirmed | medium | Bounded effect verified | Not scored |
| potential:9 | PHP runtime advisory CVE-2026-129481 | potential | critical | Not established | 9.2 (v4.0) |
| potential:10 | PHP technology disclosure | potential | info | Not established | Not scored |

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

### confirmed:1 — Exposed PHP configuration page

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** 4.3 (v3.1); CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N; source: scanner:conditional-evidence-profile; observed: HTTP 200 returned a phpinfo page with PHP version and configuration markers; information exposure verified; assumed metrics: AV:N (reachable URL does not prove public reachability); AC:L (repeatability outside test not proven); PR:L (authenticated test does not establish required privileges); UI:N (interaction model assumed); S:U (scope assumed); C:L (sensitivity/impact assumed)

**Verified bounded effect:** PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated

**Broader exploitability:** not_established beyond the authorized bounded test

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://127.0.0.1:61179/phpinfo.php

**Evidence:** HTTP 200 HTML response includes PHP Version and phpinfo-specific markers; additional evidence: response body contains "PHP Version"; additional evidence: Anonymous GET returned HTTP 200 HTML with PHPinfo-specific structural markers; public information disclosure verified, not code execution

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated; broader impact not established

**Remediation:** Remove or restrict access to phpinfo pages in deployed environments.

**Limitations:** A phpinfo-style page is accessible within the authorized crawl scope; this verifies exposure, not code execution.

### confirmed:2 — PHP diagnostic internal path disclosure

**Classification:** confirmed | **Severity:** low | **Risk:** low | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** 4.3 (v3.1); CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N; source: scanner:conditional-evidence-profile; observed: PHP diagnostic revealed an internal server-side file path and line number; no file contents or credentials retained; assumed metrics: AV:N (network scope not proven); AC:L (repeatability assumed); PR:L (test authentication assumed); UI:N and S:U (interaction/scope assumed); C:L (security impact of path disclosure assumed)

**Verified bounded effect:** PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated

**Broader exploitability:** not_established beyond the authorized bounded test

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://127.0.0.1:61179/error-demo.php?show=1

**Evidence:** PHP diagnostic exposed an absolute internal PHP file path and line number (values redacted)

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated; broader impact not established

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### confirmed:3 — Controlled local file inclusion canary observed

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Source-described bounded effect

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Verified bounded effect:** Controlled canary file inclusion (source-described); unrestricted access not established

**Broader exploitability:** not established beyond the source-described bounded effect; no broader exploitability is demonstrated

**Description and assessment:** Source classified the finding as confirmed; effect is source-described and limited to its documented scope.

**Endpoint:** http://127.0.0.1:61179/r1-fi-positive.php

**Evidence:** Controlled canary matched for GET parameter "page"; marker absent from baseline

**Exploitability detail:** Controlled canary file inclusion (source-described); unrestricted access not established

**Risk explanation:** Source-confirmed evidence and reported severity; risk applies only to demonstrated scope. Business impact and environment require operator review.

**Impact scope:** Not established beyond source evidence

**Remediation:** Use a fixed allowlist of page identifiers and resolve only approved files.

**Limitations:** A controlled test file was returned through a user-controlled file parameter; this does not prove unrestricted file access or execution.

### confirmed:4 — Controlled local file inclusion canary observed

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Source-described bounded effect

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Verified bounded effect:** Controlled canary file inclusion (source-described); unrestricted access not established

**Broader exploitability:** not established beyond the source-described bounded effect; no broader exploitability is demonstrated

**Description and assessment:** Source classified the finding as confirmed; effect is source-described and limited to its documented scope.

**Endpoint:** http://127.0.0.1:61179/traversal-vulnerable.php

**Evidence:** Controlled canary matched for GET parameter "file"; marker absent from baseline

**Exploitability detail:** Controlled canary file inclusion (source-described); unrestricted access not established

**Risk explanation:** Source-confirmed evidence and reported severity; risk applies only to demonstrated scope. Business impact and environment require operator review.

**Impact scope:** Not established beyond source evidence

**Remediation:** Use a fixed allowlist of page identifiers and resolve only approved files.

**Limitations:** A controlled test file was returned through a user-controlled file parameter; this does not prove unrestricted file access or execution.

### confirmed:5 — Bounded command interpretation in owned loopback PHP fixture

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Source-described bounded effect

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Verified bounded effect:** Owned localhost fixture demonstrated bounded command separator interpretation; unrestricted command execution and host access were not assessed

**Broader exploitability:** not established beyond the source-described bounded effect; no broader exploitability is demonstrated

**Description and assessment:** Source classified the finding as confirmed; effect is source-described and limited to its documented scope.

**Endpoint:** http://127.0.0.1:61179/command-vulnerable.php?input=%5BREDACTED%5D

**Evidence:** Workflow matched: verified

**Exploitability detail:** Fixed harmless shell separator marker (source-described); arbitrary execution not established

**Risk explanation:** Source-confirmed evidence and reported severity; risk applies only to demonstrated scope. Business impact and environment require operator review.

**Impact scope:** Not established beyond source evidence

**Remediation:** Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists.

**Limitations:** Three fixed harmless controls verify command separator interpretation in an explicitly authorized loopback fixture. This does not establish unrestricted command execution.

### confirmed:6 — Controlled PHP object instantiation during deserialization

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Source-described bounded effect

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Verified bounded effect:** Owned localhost fixture demonstrated bounded PHP object __wakeup execution; gadget-chain execution and system compromise were not assessed

**Broader exploitability:** not established beyond the source-described bounded effect; no broader exploitability is demonstrated

**Description and assessment:** Source classified the finding as confirmed; effect is source-described and limited to its documented scope.

**Endpoint:** http://127.0.0.1:61179/deser-vulnerable.php?data=%5BREDACTED%5D

**Evidence:** Workflow matched: verified

**Exploitability detail:** Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated

**Risk explanation:** Source-confirmed evidence and reported severity; risk applies only to demonstrated scope. Business impact and environment require operator review.

**Impact scope:** Not established beyond source evidence

**Remediation:** Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects.

**Limitations:** Fixed property-free lab object triggered a harmless __wakeup marker. Does not prove a gadget chain or arbitrary code execution.

### confirmed:7 — Controlled PHP upload execution verified

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Verified bounded effect:** Owned isolated PHP lab executed the fixed uploaded PHP script; not proof of arbitrary payloads or non-lab exploitation

**Broader exploitability:** not_established beyond the authorized bounded test

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://127.0.0.1:61179/upload-vulnerable/upload.php

**Evidence:** Exact approved loopback PHP script was absent before upload, uploaded via the approved form, and returned the fixed execution marker rather than its source; control cannot establish arbitrary command execution

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: Owned isolated PHP lab executed the fixed uploaded PHP script; not proof of arbitrary payloads or non-lab exploitation; broader impact not established

**Remediation:** Disallow executable upload types, store uploads outside executable web roots and enforce server-side validation

**Limitations:** Not specified

### confirmed:8 — Controlled cross-account authorization violation in owned PHP fixture

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** Bounded effect verified

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Verified bounded effect:** Alice lab session read Bob synthetic document while matched patched fixture denied the access

**Broader exploitability:** not_established beyond the authorized bounded test

**Description and assessment:** Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished.

**Endpoint:** http://127.0.0.1:61179/r8-authorization-vulnerable.php

**Evidence:** isolated Alice session read Bob dummy marker only on positive fixture; patched counterpart denied access; no real account tested

**Exploitability detail:** not_established

**Risk explanation:** Only the bounded behavior described by the evidence was verified. Business impact, additional prerequisites and unrestricted exploitation require separate validation.

**Impact scope:** Verified bounded behavior: Alice lab session read Bob synthetic document while matched patched fixture denied the access; broader impact not established

**Remediation:** Enforce server-side ownership checks on every protected object access

**Limitations:** Not specified

### potential:9 — PHP runtime advisory CVE-2026-129481

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N; source: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; observed: ; assumed metrics: 

**Endpoint:** http://127.0.0.1:61179/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.5.13; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Confirm the actual PHP interpreter build and any vendor backport; HTTP version strings alone are not authenticated binary evidence; Verify session handling plus an application- or extension-reachable callback that fatally interrupts session shutdown; Verify a subsequent request reaches the same PHP worker and encounters affected request-owned state; Verify memory ownership or use-after-free through authorized native instrumentation; version applicability does not prove exploitation; OPcache and worker-lifecycle settings affect reachability and must be evaluated in the deployment

### potential:10 — PHP technology disclosure

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** Not scored — no complete, source-attributed scoring vector supplied

**Endpoint:** http://127.0.0.1:61179/

**Evidence:** response header X-Powered-By contains "PHP"; additional evidence: Workflow matched: detected

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Consider disabling expose_php and avoid unnecessary technology disclosure.

**Limitations:** The HTTP header reveals PHP technology; it may also reveal a version.

## Technical appendix — supporting observations, controls and tests

The sections below are supporting assessment details, not additional vulnerabilities.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| p387-scan.json | Not specified | Exposed PHP configuration page | confirmed | confirmed:1 |
| p387-scan.json | Not specified | PHP diagnostic internal path disclosure | confirmed | confirmed:2 |
| p387-scan.json | Not specified | Controlled local file inclusion canary observed | confirmed, confirmed | confirmed:3, confirmed:4 |
| p387-scan.json | Not specified | Bounded command interpretation in owned loopback PHP fixture | confirmed | confirmed:5 |
| p387-scan.json | Not specified | Controlled PHP object instantiation during deserialization | confirmed | confirmed:6 |
| p387-scan.json | Not specified | Controlled PHP upload execution verified | confirmed | confirmed:7 |
| p387-scan.json | Not specified | Controlled cross-account authorization violation in owned PHP fixture | confirmed | confirmed:8 |
| p387-scan.json | Not specified | PHP runtime advisory CVE-2026-129481 | potential | potential:9 |
| p387-scan.json | Not specified | PHP technology disclosure | potential | potential:10 |
| p387-scan.json | Not specified | PHP version reconciliation | observed | observation:11 |
| p387-scan.json | Not specified | PHP runtime disclosure | observed | observation:12 |
| p387-scan.json | Not specified | PHP configuration: memory_limit | observed | observation:13 |
| p387-scan.json | Not specified | PHP configuration: file_uploads | observed | observation:14 |
| p387-scan.json | Not specified | PHP configuration: post_max_size | observed | observation:15 |
| p387-scan.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:16 |
| p387-scan.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:17 |
| p387-scan.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:18 |
| p387-scan.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:19 |
| p387-scan.json | Not specified | PHP configuration: display_errors | observed | observation:20 |
| p387-scan.json | Not specified | PHP runtime review: Memory policy | observed | observation:21 |
| p387-scan.json | Not specified | PHP runtime review: Multipart and upload policy | observed | observation:22 |
| p387-scan.json | Not specified | PHP runtime review: Session upload policy | observed | observation:23 |
| p387-scan.json | Not specified | PHP runtime review: CGI configuration policy | not_assessed | observation:24 |
| p387-scan.json | Not specified | PHP advisory catalog freshness | observed | observation:25 |
| p387-scan.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:26 |
| p387-scan.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:27 |
| p387-scan.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:28 |
| p387-scan.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:29 |
| p387-scan.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:30 |
| p387-scan.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:31 |
| p387-scan.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:32 |
| p387-scan.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:33 |
| p387-scan.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:34 |
| p387-scan.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:35 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:36 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:37 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:38 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:39 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:40 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:41 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:42 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:43 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:44 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:45 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:46 |
| p387-scan.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:47 |
| p387-scan.json | Not specified | Upload form metadata review | observed, observed | observation:48, observation:49 |
| p387-scan.json | Not specified | Repeatable SQL boolean differential on GET parameter | observed | observation:50 |
| p387-scan.json | Not specified | Controlled inert upload publicly retrievable | observed | observation:51 |
| p387-scan.json | Not specified | R8 isolated loopback PHP session lifecycle controls | observed | observation:52 |
| p387-scan.json | Not specified | PHP session-shutdown stale filename upstream version exposure | observed | observation:53 |
| p387-scan.json | Not specified | Controlled path traversal | inconclusive, inconclusive, inconclusive, inconclusive, inconclusive, observed, inconclusive, not_observed | observation:54, observation:55, observation:56, observation:57, observation:58, observation:59, observation:60, negative_control:74 |
| p387-scan.json | Not specified | SQL injection | observed, not_observed | observation:61, negative_control:75 |
| p387-scan.json | Not specified | Parameter assessment | inconclusive, inconclusive, inconclusive, inconclusive, inconclusive, inconclusive, not_observed | observation:62, observation:63, observation:64, observation:65, observation:66, observation:67, negative_control:76 |
| p387-scan.json | Not specified | Controlled file inclusion | not_observed, not_observed, not_observed, not_observed, not_observed, not_observed | negative_control:68, negative_control:69, negative_control:70, negative_control:71, negative_control:72, negative_control:73 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Exposed PHP configuration page | medium | Remove or restrict access to phpinfo pages in deployed environments. |
| confirmed:3 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:4 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:5 | 1 — Address confirmed finding | Bounded command interpretation in owned loopback PHP fixture | medium | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:6 | 1 — Address confirmed finding | Controlled PHP object instantiation during deserialization | medium | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:7 | 1 — Address confirmed finding | Controlled PHP upload execution verified | medium | Disallow executable upload types, store uploads outside executable web roots and enforce server-side validation |
| confirmed:8 | 1 — Address confirmed finding | Controlled cross-account authorization violation in owned PHP fixture | medium | Enforce server-side ownership checks on every protected object access |
| confirmed:2 | 1 — Address confirmed finding | PHP diagnostic internal path disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:9 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-129481 | critical | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| potential:10 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| p387-scan.json | dvwa-sql-blind-status | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| p387-scan.json | dvwa-sql-region | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| p387-scan.json | fi-canary | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 2 | 8 |
| p387-scan.json | generic-path-traversal | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 8 |
| p387-scan.json | generic-sql-get | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 2 |
| p387-scan.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| p387-scan.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| p387-scan.json | php-controlled-command-vulnerable | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| p387-scan.json | php-controlled-deserialization-vulnerable | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| p387-scan.json | php-header-workflow | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p387-scan.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p387-scan.json | php-session-shutdown-uaf-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| p387-scan.json | php2shell-memory-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p387-scan.json | php2shell-stale-state-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p387-scan.json | phpinfo-workflow | assessed_no_finding | workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ | 0 | 1 |
| p387-scan.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| p387-scan.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| p387-scan.json | r3-generic-upload-policy-bounded | retrieval_observed | controlled inert upload retrievable; no executable upload or server-side execution demonstrated | 1 | 2 |
| p387-scan.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| p387-scan.json | r3-upload-form-surface | applicability_observed | read-only form surface identified; no vulnerability or exploitability assessment performed | 0 | 2 |
| p387-scan.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| p387-scan.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| p387-scan.json | r5-dvwa-command-bounded | not_assessed | requires -authorize-lab -active -scope path and a private HTTP /dvwa/ root | 0 | 0 |
| p387-scan.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| p387-scan.json | r8-controlled-authorization | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| p387-scan.json | r8-controlled-session-lifecycle | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| p387-scan.json | r8-session-access-evidence | not_assessed | no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session | 0 | 0 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| p387-scan.json | http://127.0.0.1:61179/ | Not specified | Not specified | not-configured |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| p387-scan.json | 29e42044bee1070365248730baf88b93beac802621afe7dceb7b0ea23c74a154 |

| Source | Negative control rows |
|---|---|
| p387-scan.json | 9 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| p387-scan.json | http://127.0.0.1:61179/ | 8 | 2 | 28 | 6 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | p387-scan.json | http://127.0.0.1:61179/ | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | p387-scan.json | http://127.0.0.1:61179/ | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-129481 | p387-scan.json | http://127.0.0.1:61179/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.5.13; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Confirm the actual PHP interpreter build and any vendor backport; HTTP version strings alone are not authenticated binary evidence; Verify session handling plus an application- or extension-reachable callback that fatally interrupts session shutdown; Verify a subsequent request reaches the same PHP worker and encounters affected request-owned state; Verify memory ownership or use-after-free through authorized native instrumentation; version applicability does not prove exploitation; OPcache and worker-lifecycle settings affect reachability and must be evaluated in the deployment | https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| CVE-2026-17543 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | http://127.0.0.1:61179/phpinfo.php | p387-scan.json | medium | deployment_and_business_impact, broader_exploitability_not_demonstrated, cvss_scenario_assumptions_and_impact |
| confirmed:2 | PHP diagnostic internal path disclosure | http://127.0.0.1:61179/error-demo.php?show=1 | p387-scan.json | low | deployment_and_business_impact, broader_exploitability_not_demonstrated, cvss_scenario_assumptions_and_impact |
| confirmed:3 | Controlled local file inclusion canary observed | http://127.0.0.1:61179/r1-fi-positive.php | p387-scan.json | medium | deployment_and_business_impact, impact_scope |
| confirmed:4 | Controlled local file inclusion canary observed | http://127.0.0.1:61179/traversal-vulnerable.php | p387-scan.json | medium | deployment_and_business_impact, impact_scope |
| confirmed:5 | Bounded command interpretation in owned loopback PHP fixture | http://127.0.0.1:61179/command-vulnerable.php?input=%5BREDACTED%5D | p387-scan.json | medium | deployment_and_business_impact, impact_scope |
| confirmed:6 | Controlled PHP object instantiation during deserialization | http://127.0.0.1:61179/deser-vulnerable.php?data=%5BREDACTED%5D | p387-scan.json | medium | deployment_and_business_impact, impact_scope |
| confirmed:7 | Controlled PHP upload execution verified | http://127.0.0.1:61179/upload-vulnerable/upload.php | p387-scan.json | medium | deployment_and_business_impact, broader_exploitability_not_demonstrated |
| confirmed:8 | Controlled cross-account authorization violation in owned PHP fixture | http://127.0.0.1:61179/r8-authorization-vulnerable.php | p387-scan.json | medium | deployment_and_business_impact, broader_exploitability_not_demonstrated |
| potential:9 | PHP runtime advisory CVE-2026-129481 | http://127.0.0.1:61179/ | p387-scan.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:10 | PHP technology disclosure | http://127.0.0.1:61179/ | p387-scan.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Exposed PHP configuration page | confirmed | p387-scan.json | http://127.0.0.1:61179/phpinfo.php | HTTP 200 HTML response includes PHP Version and phpinfo-specific markers; additional evidence: response body contains "PHP Version"; additional evidence: Anonymous GET returned HTTP 200 HTML with PHPinfo-specific structural markers; public information disclosure verified, not code execution | Not specified |
| PHP diagnostic internal path disclosure | confirmed | p387-scan.json | http://127.0.0.1:61179/error-demo.php?show=1 | PHP diagnostic exposed an absolute internal PHP file path and line number (values redacted) | Not specified |
| Controlled local file inclusion canary observed | confirmed | p387-scan.json | http://127.0.0.1:61179/r1-fi-positive.php | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Controlled local file inclusion canary observed | confirmed | p387-scan.json | http://127.0.0.1:61179/traversal-vulnerable.php | Controlled canary matched for GET parameter "file"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Bounded command interpretation in owned loopback PHP fixture | confirmed | p387-scan.json | http://127.0.0.1:61179/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |
| Controlled PHP object instantiation during deserialization | confirmed | p387-scan.json | http://127.0.0.1:61179/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated |
| Controlled PHP upload execution verified | confirmed | p387-scan.json | http://127.0.0.1:61179/upload-vulnerable/upload.php | Exact approved loopback PHP script was absent before upload, uploaded via the approved form, and returned the fixed execution marker rather than its source; control cannot establish arbitrary command execution | Not specified |
| Controlled cross-account authorization violation in owned PHP fixture | confirmed | p387-scan.json | http://127.0.0.1:61179/r8-authorization-vulnerable.php | isolated Alice session read Bob dummy marker only on positive fixture; patched counterpart denied access; no real account tested | Not specified |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-129481 | potential | p387-scan.json | http://127.0.0.1:61179/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.5.13; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 | not_established |
| PHP technology disclosure | potential | p387-scan.json | http://127.0.0.1:61179/ | response header X-Powered-By contains "PHP"; additional evidence: Workflow matched: detected | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:61179/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server; CGI/FastCGI deployment not indicated by disclosed SAPI; other deployments and runtime conditions remain unverified. | not_established |
| PHP configuration: memory_limit | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=128M; master=128M | not_established |
| PHP configuration: file_uploads | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: post_max_size | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=8M; master=8M | not_established |
| PHP configuration: upload_max_filesize | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=2M; master=2M | not_established |
| PHP configuration: session.upload_progress.enabled | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: session.upload_progress.cleanup | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: cgi.force_redirect | not_assessed | Not specified | http://127.0.0.1:61179/phpinfo.php | Configuration value not established | not_established |
| PHP configuration: display_errors | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP runtime review: Memory policy | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: Multipart and upload policy | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: Session upload policy | observed | Not specified | http://127.0.0.1:61179/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: CGI configuration policy | not_assessed | Not specified | http://127.0.0.1:61179/phpinfo.php | One or more required configuration disclosures are missing. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://127.0.0.1:61179/ | Source snapshot: curated=3; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-27T13:44:45Z | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | p387-scan.json | http://127.0.0.1:61179/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:61179/upload-secure/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:61179/upload-vulnerable/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| Repeatable SQL boolean differential on GET parameter | observed | p387-scan.json | http://127.0.0.1:61179/sql-vulnerable.php | Repeatable GET boolean differential observed on parameter "item" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| Controlled inert upload publicly retrievable | observed | p387-scan.json | http://127.0.0.1:61179/upload-vulnerable/upload.php | Approved inert text upload was absent before POST and retrievable by exact approved URL afterwards; no script execution tested | not_established |
| R8 isolated loopback PHP session lifecycle controls | observed | p387-scan.json | http://127.0.0.1:61179/r8-session-fixture.php | Disposable PHP session rotation, pre-login cookie replay denial, logout and post-logout replay-denial controls observed; no vulnerability demonstrated | not_established |
| PHP session-shutdown stale filename upstream version exposure | observed | p387-scan.json | http://127.0.0.1:61179/ | Advisory CVE-2026-129481: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| Controlled path traversal | inconclusive | p387-scan.json | http://127.0.0.1:61179/r1-fi-positive.php?page=r1-fi-canary.txt | controlled canary prerequisite not verified | not_established |
| Controlled path traversal | inconclusive | p387-scan.json | http://127.0.0.1:61179/r1-fi-secure.php | controlled canary prerequisite not verified | not_established |
| Controlled path traversal | inconclusive | p387-scan.json | http://127.0.0.1:61179/r1-fi-secure.php?page=r1-fi-canary.txt | controlled canary prerequisite not verified | not_established |
| Controlled path traversal | inconclusive | p387-scan.json | http://127.0.0.1:61179/traversal-secure.php | controlled canary prerequisite not verified | not_established |
| Controlled path traversal | inconclusive | p387-scan.json | http://127.0.0.1:61179/traversal-secure.php?file=r1-fi-canary.txt | controlled canary prerequisite not verified | not_established |
| Controlled path traversal | observed | p387-scan.json | http://127.0.0.1:61179/traversal-vulnerable.php | controlled canary marker observed | not_established |
| Controlled path traversal | inconclusive | p387-scan.json | http://127.0.0.1:61179/traversal-vulnerable.php?file=r1-fi-canary.txt | controlled canary prerequisite not verified | not_established |
| SQL injection | observed | p387-scan.json | http://127.0.0.1:61179/sql-vulnerable.php?item=1 | repeatable boolean differential observed; SQL injection not independently confirmed | not_established |
| Parameter assessment | inconclusive | p387-scan.json | http://127.0.0.1:61179/sql-secure.php | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | inconclusive | p387-scan.json | http://127.0.0.1:61179/command-secure.php | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | inconclusive | p387-scan.json | http://127.0.0.1:61179/command-vulnerable.php | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | inconclusive | p387-scan.json | http://127.0.0.1:61179/sql-vulnerable.php | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | inconclusive | p387-scan.json | http://127.0.0.1:61179/deser-secure.php?data=%5BREDACTED%5D | request failed or response was not an eligible HTML response | Not specified |
| Parameter assessment | inconclusive | p387-scan.json | http://127.0.0.1:61179/deser-vulnerable.php?data=%5BREDACTED%5D | request failed or response was not an eligible HTML response | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled file inclusion | not_observed | p387-scan.json | http://127.0.0.1:61179/r1-fi-positive.php?page=r1-fi-canary.txt | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | p387-scan.json | http://127.0.0.1:61179/r1-fi-secure.php | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | p387-scan.json | http://127.0.0.1:61179/r1-fi-secure.php?page=r1-fi-canary.txt | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | p387-scan.json | http://127.0.0.1:61179/traversal-secure.php | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | p387-scan.json | http://127.0.0.1:61179/traversal-secure.php?file=r1-fi-canary.txt | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | p387-scan.json | http://127.0.0.1:61179/traversal-vulnerable.php?file=r1-fi-canary.txt | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled path traversal | not_observed | p387-scan.json | http://127.0.0.1:61179/r1-fi-positive.php | bounded controls completed without marker observation | not_established |
| SQL injection | not_observed | p387-scan.json | http://127.0.0.1:61179/sql-secure.php?item=1 | true and false controls produced equivalent responses | Not specified |
| Parameter assessment | not_observed | p387-scan.json | http://127.0.0.1:61179/error-demo.php?show=1 | benign marker not reflected in an eligible HTML response | Not specified |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Exposed PHP configuration page | medium | medium | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Verified bounded behavior: PHP configuration information was retrieved from an HTTP 200 phpinfo page; no further exploitation demonstrated; broader impact not established | Remove or restrict access to phpinfo pages in deployed environments. |
| confirmed:2 | PHP diagnostic internal path disclosure | low | low | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | Not specified | not_established; not_established; Verified bounded behavior: PHP diagnostic disclosed an internal PHP path and line number; actual file contents, credentials and further exploitation were not demonstrated; broader impact not established | Disable detailed error display in production and log diagnostics privately. |
| confirmed:3 | Controlled local file inclusion canary observed | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-98 | A05:2025 Injection | source_described_effect; Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:4 | Controlled local file inclusion canary observed | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-98 | A05:2025 Injection | source_described_effect; Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:5 | Bounded command interpretation in owned loopback PHP fixture | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-78 | A05:2025 Injection | source_described_effect; Fixed harmless shell separator marker (source-described); arbitrary execution not established; Not established beyond source evidence | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:6 | Controlled PHP object instantiation during deserialization | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-502 | A08:2025 Software or Data Integrity Failures | source_described_effect; Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated; Not established beyond source evidence | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:7 | Controlled PHP upload execution verified | medium | medium | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | Not specified | not_established; not_established; Verified bounded behavior: Owned isolated PHP lab executed the fixed uploaded PHP script; not proof of arbitrary payloads or non-lab exploitation; broader impact not established | Disallow executable upload types, store uploads outside executable web roots and enforce server-side validation |
| confirmed:8 | Controlled cross-account authorization violation in owned PHP fixture | medium | medium | source_confirmed; Verified bounded effect documented by the source; further exploitation and broader security impact remain unestablished. | Not specified | Not specified | not_established; not_established; Verified bounded behavior: Alice lab session read Bob synthetic document while matched patched fixture denied the access; broader impact not established | Enforce server-side ownership checks on every protected object access |
| potential:9 | PHP runtime advisory CVE-2026-129481 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| potential:10 | PHP technology disclosure | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| observation:11 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:12 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:13 | PHP configuration: memory_limit | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:14 | PHP configuration: file_uploads | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:15 | PHP configuration: post_max_size | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:16 | PHP configuration: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:17 | PHP configuration: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:18 | PHP configuration: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:19 | PHP configuration: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:20 | PHP configuration: display_errors | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:21 | PHP runtime review: Memory policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review resource limits and vendor security updates with the administrator. |
| observation:22 | PHP runtime review: Multipart and upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review upload size and content policies; validate using approved benign fixtures. |
| observation:23 | PHP runtime review: Session upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review session cleanup and isolation configuration with the administrator. |
| observation:24 | PHP runtime review: CGI configuration policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review deployment configuration and vendor security guidance. |
| observation:25 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:26 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:27 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:28 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:42 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:43 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:44 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:45 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:46 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:47 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:48 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:49 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:50 | Repeatable SQL boolean differential on GET parameter | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Parameterize database queries and validate input; review server-side database access paths. |
| observation:51 | Controlled inert upload publicly retrievable | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:52 | R8 isolated loopback PHP session lifecycle controls | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:53 | PHP session-shutdown stale filename upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a verified PHP 8.3.37 / 8.4.28 / 8.5.13 fix or documented vendor backport. |
| observation:54 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:55 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:56 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:57 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:58 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:59 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:60 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:61 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:62 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:63 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:64 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:65 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:66 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:67 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:68 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:69 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:70 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:71 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:72 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:73 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:74 | Controlled path traversal | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| negative_control:75 | SQL injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:76 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
