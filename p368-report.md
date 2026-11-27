# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.36 | **Generated (UTC):** 2026-11-26T11:12:52Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 0 | Potential findings: 1 | Observations: 26 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 0 source-confirmed findings, 1 potential findings, 26 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| p368-r3-php-policy.json | Not specified | PHP technology disclosure via workflow | potential | potential:1 |
| p368-r3-php-policy.json | Not specified | PHP version reconciliation | observed | observation:2 |
| p368-r3-php-policy.json | Not specified | PHP advisory catalog freshness | observed | observation:3 |
| p368-r3-php-policy.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:4 |
| p368-r3-php-policy.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:5 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:6 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:7 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:8 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:9 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:10 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:11 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:12 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:13 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:14 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:15 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:16 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:17 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:18 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:19 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:20 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:21 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:22 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:23 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:24 |
| p368-r3-php-policy.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:25 |
| p368-r3-php-policy.json | Not specified | Upload form metadata review | observed | observation:26 |
| p368-r3-php-policy.json | Not specified | Parameter assessment | inconclusive | observation:27 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:1 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| p368-r3-php-policy.json | dvwa-sql-blind-status | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| p368-r3-php-policy.json | dvwa-sql-region | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| p368-r3-php-policy.json | fi-canary | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| p368-r3-php-policy.json | generic-path-traversal | not_assessed | requires -active and an explicitly configured FI canary | 0 | 0 |
| p368-r3-php-policy.json | generic-sql-get | not_assessed | no eligible in-scope GET parameters after workflow candidate selection and safety filtering | 0 | 0 |
| p368-r3-php-policy.json | generic-sql-post | not_assessed | no eligible read-only POST form with explicit local configuration on target page | 0 | 0 |
| p368-r3-php-policy.json | php-controlled-command-secure | not_assessed | not_applicable: R5 control requires explicit authorization and an exact loopback endpoint | 0 | 0 |
| p368-r3-php-policy.json | php-header-workflow | result_observed | workflow evidence recorded; confirmed, potential, observation and chain counts are separate; no automatic exploitability claim | 1 | 0 |
| p368-r3-php-policy.json | php-runtime-error | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p368-r3-php-policy.json | php2shell-memory-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p368-r3-php-policy.json | php2shell-stale-state-advisory | not_assessed | no verified workflow assessment executed | 0 | 0 |
| p368-r3-php-policy.json | phpinfo-workflow | inconclusive | at least one parameter assessment inconclusive | 0 | 1 |
| p368-r3-php-policy.json | r2-cgi-prerequisite | not_assessed | no separately authorized in-scope -cgi-check-url configured | 0 | 0 |
| p368-r3-php-policy.json | r2-session-upload-progress | not_assessed | no explicitly approved loopback -r2-progress-url endpoint configured | 0 | 0 |
| p368-r3-php-policy.json | r3-generic-upload-policy-bounded | retrieval_and_php_extension_denied | bounded inert upload control evidence recorded; file execution and exploitability not established | 0 | 1 |
| p368-r3-php-policy.json | r3-mutillidae-upload-bounded | not_assessed | requires -authorize-lab -active -scope path and private HTTP /mutillidae/ root | 0 | 0 |
| p368-r3-php-policy.json | r3-upload-form-surface | applicability_observed | read-only form surface identified; no vulnerability or exploitability assessment performed | 0 | 1 |
| p368-r3-php-policy.json | r4-php-serialized-post-bounded | not_assessed | R4 bounded POST requires exact loopback lab, -active -authorize-lab and -r4-control-file | 0 | 0 |
| p368-r3-php-policy.json | r4-serialization-input-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| p368-r3-php-policy.json | r5-dvwa-command-bounded | not_assessed | requires -authorize-lab -active -scope path and a private HTTP /dvwa/ root | 0 | 0 |
| p368-r3-php-policy.json | r8-authentication-form-surface | not_assessed | no matching discovered in-scope form surface; source/reachability not verified | 0 | 0 |
| p368-r3-php-policy.json | r8-controlled-session-lifecycle | not_assessed | requires -active -authorize-lab and VULNORA_R8_LIFECYCLE_APPROVED=YES | 0 | 0 |
| p368-r3-php-policy.json | r8-session-access-evidence | not_assessed | no verified cookie-dependent protected-resource access; configure -session-verify-url and -session-verify-marker with authorized session | 0 | 0 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | Not specified | Not specified | not-configured |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| p368-r3-php-policy.json | 5fd64ad1182ebe10c8012e993236187fb42521bc67b91ae69eda8cc8ecabcef8 |

| Source | Negative control rows |
|---|---|
| p368-r3-php-policy.json | 0 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | 0 | 1 | 1 | 2 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | upstream_fixed_range / not_demonstrated | critical / medium | upstream_range_only_vendor_review_required | Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed;  | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-17543 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| potential:1 | PHP technology disclosure via workflow | http://127.0.0.1:8080/r3lab/ | p368-r3-php-policy.json | provisional_informational | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure via workflow | potential | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | Workflow matched: detected | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:8080/r3lab/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://127.0.0.1:8080/r3lab/ | Source snapshot: curated=2; discovered=20; freshness=recent; last successful refresh=2026-11-25T11:18:55Z; evaluated=2026-11-26T10:52:58Z | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:8080/r3lab/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| Parameter assessment | inconclusive | p368-r3-php-policy.json | http://127.0.0.1:8080/r3lab/phpinfo.php | PHPinfo structural markers were insufficient | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| potential:1 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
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
| observation:26 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:27 | Parameter assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
