# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.36 | **Generated (UTC):** 2026-11-26T13:40:32Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 1 | Potential findings: 5 | Observations: 32 | Negative controls: 3 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 1 source-confirmed findings, 5 potential findings, 32 observations, 3 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, risk is qualitative (not CVSS), and a confirmed vulnerability does not automatically imply demonstrated exploitation.

### confirmed:1 — Bounded command interpretation in explicitly authorized DVWA Low lab

**Classification:** confirmed | **Severity:** medium | **Risk:** medium | **Confidence:** source_confirmed | **Exploitability:** not_established

**Endpoint:** http://192.168.28.130/dvwa/vulnerabilities/exec/

**Evidence:** Workflow matched: verified

**Exploitability detail:** not_established

**Risk explanation:** Source-confirmed finding and reported severity; exploitability is not established. Scope, business impact and risk require review.

**Impact scope:** Not established beyond source evidence

**Remediation:** Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation.

**Limitations:** Automatic catalog entry for an opt-in, private DVWA Low fixture. Fixed ping and echo controls only; a positive result demonstrates lab shell separator interpretation, not arbitrary access.

### potential:2 — PHP runtime advisory CVE-2026-109618

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** not_established

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:3 — PHP runtime advisory CVE-2026-109619

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** not_established

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:4 — Possible PHP error disclosure

**Classification:** potential | **Severity:** low | **Risk:** provisional_low | **Confidence:** heuristic_review_required | **Exploitability:** not_established

**Endpoint:** http://192.168.28.130/dvwa/instructions.php

**Evidence:** Response resembles a PHP runtime error and references PHP

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable detailed error display in production and log diagnostics privately.

**Limitations:** A publicly visible error may disclose implementation details or paths.

### potential:5 — PHP technology disclosure via workflow

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** not_established

**Endpoint:** http://192.168.28.130/dvwa/

**Evidence:** Workflow matched: detected

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Disable unnecessary expose_php headers in production

**Limitations:** PHP technology revealed through HTTP header

### potential:6 — Reflected input (XSS requires further verification)

**Classification:** potential | **Severity:** info | **Risk:** provisional_informational | **Confidence:** heuristic_review_required | **Exploitability:** not_established

**Endpoint:** http://192.168.28.130/dvwa/vulnerabilities/xss_r/

**Evidence:** Benign marker reflected in HTML response for GET parameter "name"; inert HTML metacharacters returned without escaping; context and XSS execution unverified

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
| dvwa-authorized-auto.json | Not specified | Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | confirmed:1 |
| dvwa-authorized-auto.json | Not specified | PHP runtime advisory CVE-2026-109618 | potential | potential:2 |
| dvwa-authorized-auto.json | Not specified | PHP runtime advisory CVE-2026-109619 | potential | potential:3 |
| dvwa-authorized-auto.json | Not specified | Possible PHP error disclosure | potential | potential:4 |
| dvwa-authorized-auto.json | Not specified | PHP technology disclosure via workflow | potential | potential:5 |
| dvwa-authorized-auto.json | Not specified | Reflected input (XSS requires further verification) | potential | potential:6 |
| dvwa-authorized-auto.json | Not specified | PHP version reconciliation | observed | observation:7 |
| dvwa-authorized-auto.json | Not specified | PHP advisory catalog freshness | observed | observation:8 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:9 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:10 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:11 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:12 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:13 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:14 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:15 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:16 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:17 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:18 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:19 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:20 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:21 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:22 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:23 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:24 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:25 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:26 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:27 |
| dvwa-authorized-auto.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:28 |
| dvwa-authorized-auto.json | Not specified | Upload form metadata review | observed | observation:29 |
| dvwa-authorized-auto.json | Not specified | Bounded SQL boolean compatibility observation | observed, observed | observation:30, observation:31 |
| dvwa-authorized-auto.json | Not specified | PHP2Shell memory cleanup upstream version exposure | observed | observation:32 |
| dvwa-authorized-auto.json | Not specified | PHP2Shell stale request state upstream version exposure | observed | observation:33 |
| dvwa-authorized-auto.json | Not specified | Parameter assessment | observed, observed, observed, skipped, not_observed, not_observed | observation:34, observation:35, observation:37, observation:38, negative_control:40, negative_control:41 |
| dvwa-authorized-auto.json | Not specified | SQL injection | skipped, not_observed | observation:36, negative_control:39 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Bounded command interpretation in explicitly authorized DVWA Low lab | medium | Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation. |
| potential:2 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109618 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:3 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109619 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | 2 — Validate potential finding | Possible PHP error disclosure | low | Disable detailed error display in production and log diagnostics privately. |
| potential:5 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:6 | 2 — Validate potential finding | Reflected input (XSS requires further verification) | info | Apply context-appropriate output encoding and review the reflection context. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| dvwa-authorized-auto.json | dvwa-sql-blind-status | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| dvwa-authorized-auto.json | dvwa-sql-region | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 1 |
| dvwa-authorized-auto.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| dvwa-authorized-auto.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| dvwa-authorized-auto.json | generic-sql-get | inconclusive | some inputs assessed without a finding, but other inputs skipped; no complete negative conclusion | 0 | 2 |
| dvwa-authorized-auto.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| dvwa-authorized-auto.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| dvwa-authorized-auto.json | php-header-workflow | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 0 |
| dvwa-authorized-auto.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| dvwa-authorized-auto.json | php2shell-memory-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| dvwa-authorized-auto.json | php2shell-stale-state-advisory | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 0 | 0 |
| dvwa-authorized-auto.json | phpinfo-workflow | assessed_no_finding | workflow-specific parameter assessments recorded without a positive finding; independent scanner findings may differ | 0 | 1 |
| dvwa-authorized-auto.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| dvwa-authorized-auto.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| dvwa-authorized-auto.json | r3-generic-upload-policy-bounded | not_assessed | R3 generic upload requires exact loopback path, -active -authorize-lab, finite -max-requests and -r3-control-file | 0 | 0 |
| dvwa-authorized-auto.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| dvwa-authorized-auto.json | r3-upload-form-surface | applicability_observed | read-only form surface identified; no vulnerability or exploitability assessment performed | 0 | 1 |
| dvwa-authorized-auto.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| dvwa-authorized-auto.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| dvwa-authorized-auto.json | r5-dvwa-command-bounded | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 1 |
| dvwa-authorized-auto.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| dvwa-authorized-auto.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| dvwa-authorized-auto.json | r8-session-access-evidence | applicability_observed | verified cookie-dependent protected-resource access; no authentication vulnerability demonstrated | 0 | 1 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | Not specified | Not specified | authenticated_verified_with_cookie |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| dvwa-authorized-auto.json | fe26d3a44b71804a50492a199b58e625bc5e82bf60a5927cfdd57d2f13456bd6 |

| Source | Negative control rows |
|---|---|
| dvwa-authorized-auto.json | 3 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | 6 | 10 | 9 | 2 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-17543 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| confirmed:1 | Bounded command interpretation in explicitly authorized DVWA Low lab | http://192.168.28.130/dvwa/vulnerabilities/exec/ | dvwa-authorized-auto.json | medium | deployment_and_business_impact, effect_evidence, impact_scope |
| potential:2 | PHP runtime advisory CVE-2026-109618 | http://192.168.28.130/dvwa/ | dvwa-authorized-auto.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:3 | PHP runtime advisory CVE-2026-109619 | http://192.168.28.130/dvwa/ | dvwa-authorized-auto.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:4 | Possible PHP error disclosure | http://192.168.28.130/dvwa/instructions.php | dvwa-authorized-auto.json | provisional_low | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:5 | PHP technology disclosure via workflow | http://192.168.28.130/dvwa/ | dvwa-authorized-auto.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:6 | Reflected input (XSS requires further verification) | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | dvwa-authorized-auto.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Bounded command interpretation in explicitly authorized DVWA Low lab | confirmed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/exec/ | Workflow matched: verified | Not specified |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-109618 | potential | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | potential | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| Possible PHP error disclosure | potential | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/instructions.php | Response resembles a PHP runtime error and references PHP | Not specified |
| PHP technology disclosure via workflow | potential | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | Workflow matched: detected | Not specified |
| Reflected input (XSS requires further verification) | potential | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | Benign marker reflected in HTML response for GET parameter "name"; inert HTML metacharacters returned without escaping; context and XSS execution unverified | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://192.168.28.130/dvwa/ | 8.2.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://192.168.28.130/dvwa/ | Source snapshot: curated=2; discovered=20; freshness=stale; last successful refresh=2026-11-25T11:18:55Z; evaluated=2026-11-26T11:35:00Z | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| Upload form metadata review | observed | Not specified | http://192.168.28.130/dvwa/vulnerabilities/upload/ | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| Bounded SQL boolean compatibility observation | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/ | Repeatable GET boolean differential observed on parameter "id" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| Bounded SQL boolean compatibility observation | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/ | Repeatable GET boolean differential observed on parameter "id" with independent baseline/true/false controls; SQL injection not independently confirmed | not_established |
| PHP2Shell memory cleanup upstream version exposure | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | Advisory CVE-2026-109618: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| PHP2Shell stale request state upstream version exposure | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/ | Advisory CVE-2026-109619: version in upstream affected range; exposure potential, exploitation not verified | not_established |
| Parameter assessment | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/?id=1 | repeatable configured HTTP 404 false-branch difference; cause and SQL exploitability unverified | not_established |
| Parameter assessment | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/?id=1 | repeatable application-result differential; exploitability not confirmed | not_established |
| SQL injection | skipped | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/brute/?username=1 | safety filter | Not specified |
| Parameter assessment | observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/ | inert HTML metacharacters returned without escaping; context and XSS execution unverified | not_established |
| Parameter assessment | skipped | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/sqli_blind/ | active probe budget exhausted | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | not_observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/xss_r/?name=1 | true and false controls produced equivalent responses | Not specified |
| Parameter assessment | not_observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/phpinfo.php | anonymous request redirected; public PHPinfo exposure not demonstrated | Not specified |
| Parameter assessment | not_observed | dvwa-authorized-auto.json | http://192.168.28.130/dvwa/vulnerabilities/sqli/ | benign marker not reflected in an eligible HTML response | Not specified |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Bounded command interpretation in explicitly authorized DVWA Low lab | medium | medium | source_confirmed; Source classified the finding as confirmed, but no explicit effect was supplied. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Do not concatenate untrusted input into shell commands; use safe APIs and strict input validation. |
| potential:2 | PHP runtime advisory CVE-2026-109618 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:3 | PHP runtime advisory CVE-2026-109619 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:4 | Possible PHP error disclosure | low | provisional_low | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable detailed error display in production and log diagnostics privately. |
| potential:5 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:6 | Reflected input (XSS requires further verification) | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply context-appropriate output encoding and review the reflection context. |
| observation:7 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:8 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:9 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:10 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:11 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:12 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:13 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:14 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:15 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:16 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:17 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:18 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:19 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:20 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:21 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:22 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:23 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:24 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:30 | Bounded SQL boolean compatibility observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review database query parameterization and verify independently. |
| observation:31 | Bounded SQL boolean compatibility observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review database query parameterization and verify independently. |
| observation:32 | PHP2Shell memory cleanup upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:33 | PHP2Shell stale request state upstream version exposure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Update PHP to an upstream fixed version or verify a vendor security backport. |
| observation:34 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:35 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:36 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:37 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:38 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:39 | SQL injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:40 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:41 | Parameter assessment | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
