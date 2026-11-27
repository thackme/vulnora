# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-26T20:57:08Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 0 | Potential findings: 0 | Observations: 2 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 0 source-confirmed findings, 0 potential findings, 2 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.

### Findings summary

| ID | Finding | Status | Severity | Exploitability | CVSS |
|---|---|---|---|---|---|

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

No confirmed or potential findings in the supplied reports.

## Technical appendix — supporting observations, controls and tests

The sections below are supporting assessment details, not additional vulnerabilities.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| p389-r2-native-evidence.json | Not specified | PHP-FPM worker shutdown security regression (CVE-2026-129481) | observed | observation:1 |
| p389-r2-native-evidence.json | Not specified | Assessment coverage | no_reported_findings | observation:2 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| p389-r2-native-evidence.json | local PHP-FPM regression fixtures (8.3.36 vs 8.3.37) | Not specified | local_r2_worker_lifecycle_regression | Not specified |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| p389-r2-native-evidence.json | 8d95dab06de067f2320f63a0e1a9dc45a6eb6ab9cc2ee860166412a3edcdfd45 |

| Source | Negative control rows |
|---|---|
| p389-r2-native-evidence.json | 0 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| p389-r2-native-evidence.json | local PHP-FPM regression fixtures (8.3.36 vs 8.3.37) | 0 | 0 | 0 | 0 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

No entries in the supplied reports.

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP-FPM worker shutdown security regression (CVE-2026-129481) | observed | p389-r2-native-evidence.json | local PHP-FPM regression fixtures (8.3.36 vs 8.3.37) | Upstream FPM regression on official PHP 8.3.36 failed (1 failed, 0 passed); PHP 8.3.37 passed (0 failed, 1 passed). Affected-version .diff: expected bool(true), actual bool(false); missing expected PHP-FPM WARNING/NOTICE worker shutdown messages; evidence SHA-256: affected=7ef462c222787a7281554a761f6b036fd5846cc9b85d0d82d645069396042074, fixed=0f0ba23db364c566c228401eb65ab671e6a678c93d531794d790598260906c9a, diff=7cabe32a7b11bec0a92ef5eb611ec126e0800934bdef7c401e4765a3ae17b93a | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| observation:1 | PHP-FPM worker shutdown security regression (CVE-2026-129481) | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Use fixed upstream PHP release or vendor-patched package, validating deployment-specific backports. |
| observation:2 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
