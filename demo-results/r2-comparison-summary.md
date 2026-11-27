# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-27T11:06:12Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 2 | Confirmed findings: 0 | Potential findings: 1 | Observations: 52 | Negative controls: 2 | Manual evidence: 0

## Executive summary

Offline review of 2 supplied completed reports: 0 source-confirmed findings, 1 potential findings, 52 observations, 2 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.

### Findings summary

| ID | Finding | Status | Severity | Exploitability | CVSS |
|---|---|---|---|---|---|
| potential:1 | PHP runtime advisory CVE-2026-129481 | potential | critical | Not established | 9.2 (v4.0) |

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

### potential:1 — PHP runtime advisory CVE-2026-129481

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N; source: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; observed: ; assumed metrics: 

**Endpoint:** http://127.0.0.1:18136/runtime.php

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.3.37; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Confirm the actual PHP interpreter build and any vendor backport; HTTP version strings alone are not authenticated binary evidence; Verify session handling plus an application- or extension-reachable callback that fatally interrupts session shutdown; Verify a subsequent request reaches the same PHP worker and encounters affected request-owned state; Verify memory ownership or use-after-free through authorized native instrumentation; version applicability does not prove exploitation; OPcache and worker-lifecycle settings affect reachability and must be evaluated in the deployment

## Technical appendix — supporting observations, controls and tests

The sections below are supporting assessment details, not additional vulnerabilities.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| r2-affected-scan.json | Not specified | PHP runtime advisory CVE-2026-129481 | potential | potential:1 |
| r2-affected-scan.json | Not specified | PHP version reconciliation | observed | observation:2 |
| r2-affected-scan.json | Not specified | PHP advisory catalog freshness | observed | observation:3 |
| r2-affected-scan.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:4 |
| r2-affected-scan.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:5 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:6 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:7 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:8 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:9 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:10 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:11 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:12 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:13 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:14 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:15 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:16 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:17 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:18 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:19 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:20 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:21 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:22 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:23 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:24 |
| r2-affected-scan.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:25 |
| r2-affected-scan.json | Not specified | PHP session-shutdown stale filename upstream version exposure | observed | observation:26 |
| r2-affected-scan.json | Not specified | Controlled PHP deserialization | inconclusive | observation:27 |
| r2-affected-scan.json | Not specified | Parameter assessment | not_observed | negative_control:54 |
| r2-fixed-scan.json | Not specified | PHP version reconciliation | observed | observation:28 |
| r2-fixed-scan.json | Not specified | PHP advisory catalog freshness | observed | observation:29 |
| r2-fixed-scan.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:30 |
| r2-fixed-scan.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:31 |
| r2-fixed-scan.json | Not specified | PHP runtime advisory CVE-2026-129481 | advisory_review | observation:32 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:33 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:34 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:35 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:36 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:37 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:38 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:39 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:40 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:41 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:42 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:43 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:44 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:45 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:46 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:47 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:48 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:49 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:50 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:51 |
| r2-fixed-scan.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:52 |
| r2-fixed-scan.json | Not specified | Controlled PHP deserialization | inconclusive | observation:53 |
| r2-fixed-scan.json | Not specified | Parameter assessment | not_observed | negative_control:55 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:1 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-129481 | critical | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| r2-affected-scan.json | dvwa-sql-blind-status | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| r2-affected-scan.json | dvwa-sql-region | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| r2-affected-scan.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| r2-affected-scan.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| r2-affected-scan.json | generic-sql-get | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| r2-affected-scan.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| r2-affected-scan.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| r2-affected-scan.json | php-controlled-command-vulnerable | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| r2-affected-scan.json | php-controlled-deserialization-vulnerable | inconclusive | at least one parameter assessment inconclusive | 0 | 1 |
| r2-affected-scan.json | php-header-workflow | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-affected-scan.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-affected-scan.json | php-session-shutdown-uaf-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| r2-affected-scan.json | php2shell-memory-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-affected-scan.json | php2shell-stale-state-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-affected-scan.json | phpinfo-workflow | assessed_no_finding | workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ | 0 | 1 |
| r2-affected-scan.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| r2-affected-scan.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| r2-affected-scan.json | r3-generic-upload-policy-bounded | not_assessed | R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file | 0 | 0 |
| r2-affected-scan.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| r2-affected-scan.json | r3-upload-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| r2-affected-scan.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| r2-affected-scan.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| r2-affected-scan.json | r5-dvwa-command-bounded | not_assessed | requires -authorize-lab -active -scope path and a private HTTP /dvwa/ root | 0 | 0 |
| r2-affected-scan.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| r2-affected-scan.json | r8-controlled-authorization | not_assessed | requires explicit R8 authorization fixture approval | 0 | 0 |
| r2-affected-scan.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| r2-affected-scan.json | r8-session-access-evidence | not_assessed | no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session | 0 | 0 |
| r2-fixed-scan.json | dvwa-sql-blind-status | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| r2-fixed-scan.json | dvwa-sql-region | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| r2-fixed-scan.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| r2-fixed-scan.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| r2-fixed-scan.json | generic-sql-get | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| r2-fixed-scan.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| r2-fixed-scan.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| r2-fixed-scan.json | php-controlled-command-vulnerable | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| r2-fixed-scan.json | php-controlled-deserialization-vulnerable | inconclusive | at least one parameter assessment inconclusive | 0 | 1 |
| r2-fixed-scan.json | php-header-workflow | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-fixed-scan.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-fixed-scan.json | php-session-shutdown-uaf-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-fixed-scan.json | php2shell-memory-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-fixed-scan.json | php2shell-stale-state-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| r2-fixed-scan.json | phpinfo-workflow | assessed_no_finding | workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ | 0 | 1 |
| r2-fixed-scan.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| r2-fixed-scan.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| r2-fixed-scan.json | r3-generic-upload-policy-bounded | not_assessed | R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file | 0 | 0 |
| r2-fixed-scan.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| r2-fixed-scan.json | r3-upload-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| r2-fixed-scan.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| r2-fixed-scan.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| r2-fixed-scan.json | r5-dvwa-command-bounded | not_assessed | requires -authorize-lab -active -scope path and a private HTTP /dvwa/ root | 0 | 0 |
| r2-fixed-scan.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| r2-fixed-scan.json | r8-controlled-authorization | not_assessed | requires explicit R8 authorization fixture approval | 0 | 0 |
| r2-fixed-scan.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| r2-fixed-scan.json | r8-session-access-evidence | not_assessed | no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session | 0 | 0 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | Not specified | Not specified | not-configured |
| r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | Not specified | Not specified | not-configured |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| r2-affected-scan.json | 932c675343c3b4640c3ddf7a657b2e52da9832e686279a83b11c5a1260369564 |
| r2-fixed-scan.json | 5fb1ec4ce5426aeb84076b703d84ea10f54ca2e426012367d02045b22fc4054c |

| Source | Negative control rows |
|---|---|
| r2-affected-scan.json | 1 |
| r2-fixed-scan.json | 1 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | 0 | 0 | 2 | 0 | metadata_only |
| r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | 0 | 0 | 2 | 0 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-129481 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.3.37; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Confirm the actual PHP interpreter build and any vendor backport; HTTP version strings alone are not authenticated binary evidence; Verify session handling plus an application- or extension-reachable callback that fatally interrupts session shutdown; Verify a subsequent request reaches the same PHP worker and encounters affected request-owned state; Verify memory ownership or use-after-free through authorized native instrumentation; version applicability does not prove exploitation; OPcache and worker-lifecycle settings affect reachability and must be evaluated in the deployment | https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| CVE-2026-17543 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2000-0967 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-129481 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.3.37; deployment integrity and other weaknesses are not assessed;  | https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| CVE-2026-17543 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| potential:1 | PHP runtime advisory CVE-2026-129481 | http://127.0.0.1:18136/runtime.php | r2-affected-scan.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-129481 | potential | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | upstream_affected_range / potential: Observed version predates upstream fixed release 8.3.37; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 | not_established |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:18136/runtime.php | 8.3.36: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://127.0.0.1:18136/runtime.php | Source snapshot: curated=3; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-27T11:05:55Z | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| PHP session-shutdown stale filename upstream version exposure | observed | r2-affected-scan.json | http://127.0.0.1:18136/runtime.php | Advisory CVE-2026-129481: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| Controlled PHP deserialization | inconclusive | r2-affected-scan.json | http://127.0.0.1:18136/deser-vulnerable.php | fixed deserialization controls returned unexpected status or failed independent marker validation | Not specified |
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:18137/runtime.php | 8.3.37: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://127.0.0.1:18137/runtime.php | Source snapshot: curated=3; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-27T11:05:55Z | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.3.36; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-129481 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.3.37; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | r2-fixed-scan.json | http://127.0.0.1:18137/runtime.php | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| Controlled PHP deserialization | inconclusive | r2-fixed-scan.json | http://127.0.0.1:18137/deser-vulnerable.php | fixed deserialization controls returned unexpected status or failed independent marker validation | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Parameter assessment | not_observed | r2-affected-scan.json | http://127.0.0.1:18136/phpinfo.php | anonymous access denied or PHPinfo resource absent | Not specified |
| Parameter assessment | not_observed | r2-fixed-scan.json | http://127.0.0.1:18137/phpinfo.php | anonymous access denied or PHPinfo resource absent | Not specified |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| potential:1 | PHP runtime advisory CVE-2026-129481 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| observation:2 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:3 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:4 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:5 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:6 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:7 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:8 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:9 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:10 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:11 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:12 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:13 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:14 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:15 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:16 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:17 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:18 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:19 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:20 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:21 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:22 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:23 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:24 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP session-shutdown stale filename upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a verified PHP 8.3.37 / 8.4.28 / 8.5.13 fix or documented vendor backport. |
| observation:27 | Controlled PHP deserialization | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:28 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:29 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:30 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:31 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:32 | PHP runtime advisory CVE-2026-129481 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| observation:33 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:42 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:43 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:44 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:45 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:46 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:47 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:48 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:49 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:50 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:51 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:52 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:53 | Controlled PHP deserialization | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:54 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:55 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
