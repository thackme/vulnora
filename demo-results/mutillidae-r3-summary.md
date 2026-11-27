# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.50 | **Generated (UTC):** 2026-11-27T13:40:11Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 0 | Potential findings: 2 | Observations: 23 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 0 source-confirmed findings, 2 potential findings, 23 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Security findings

Only confirmed and potential findings appear in this section. Severity is source-reported, a confirmed vulnerability does not automatically imply demonstrated exploitation.

### Findings summary

| ID | Finding | Status | Severity | Exploitability | CVSS |
|---|---|---|---|---|---|
| potential:1 | PHP runtime advisory CVE-2026-109618 | potential | critical | Not established | 9.2 (v4.0) |
| potential:2 | PHP runtime advisory CVE-2026-109619 | potential | critical | Not established | 9.2 (v4.0) |

Published CVE scores are advisory references. † marks a hypothetical CVSS scenario based on explicit assumptions, NOT confirmed impact or exploitability.

### potential:1 — PHP runtime advisory CVE-2026-109618

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: https://nvd.nist.gov/vuln/detail/CVE-2026-109618; observed: ; assumed metrics: 

**Endpoint:** http://192.168.28.130/mutillidae/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

### potential:2 — PHP runtime advisory CVE-2026-109619

**Classification:** potential | **Severity:** critical | **Risk:** provisional_critical | **Confidence:** heuristic_review_required | **Exploitability:** Not established

**CVSS:** 9.2 (v4.0); CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X; source: https://nvd.nist.gov/vuln/detail/CVE-2026-109619; observed: ; assumed metrics: 

**Endpoint:** http://192.168.28.130/mutillidae/

**Evidence:** upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619

**Exploitability detail:** not_established

**Risk explanation:** Potential evidence and source severity; validate prerequisites and impact before accepting risk.

**Impact scope:** Not established beyond source evidence

**Remediation:** Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations.

**Limitations:** Version applicability only; vendor backports and vulnerable runtime prerequisites remain unverified. Unverified conditions: Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable

## Technical appendix — supporting observations, controls and tests

The sections below are supporting assessment details, not additional vulnerabilities.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| mutillidae-r3-upload.json | Not specified | PHP runtime advisory CVE-2026-109618 | potential | potential:1 |
| mutillidae-r3-upload.json | Not specified | PHP runtime advisory CVE-2026-109619 | potential | potential:2 |
| mutillidae-r3-upload.json | Not specified | PHP version reconciliation | observed | observation:3 |
| mutillidae-r3-upload.json | Not specified | PHP advisory catalog freshness | observed | observation:4 |
| mutillidae-r3-upload.json | Not specified | PHP runtime advisory CVE-2026-129481 | advisory_review | observation:5 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:6 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:7 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:8 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:9 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:10 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:11 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:12 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:13 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:14 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:15 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:16 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:17 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:18 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:19 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:20 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:21 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:22 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:23 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:24 |
| mutillidae-r3-upload.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:25 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:1 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109618 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:2 | 2 — Validate potential finding | PHP runtime advisory CVE-2026-109619 | critical | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |

## Workflow execution outcomes

Each row is retained from its source report. Skipped and inconclusive outcomes do not establish vulnerability absence.

| Source | Workflow ID | Outcome | Reason | Findings | Parameter assessments |
|---|---|---|---|---:|---:|
| mutillidae-r3-upload.json | r3-mutillidae-upload-bounded | applicability_observed | bounded inert upload policy controls recorded; refer to parameter assessment; no vulnerability confirmed | 0 | 1 |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | Not specified | Not specified | authenticated_verified_with_credentials |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| mutillidae-r3-upload.json | fb044c4432da375e159d4ab0b6fd4936def5bb89f77373d0fd335b91102711b3 |

| Source | Negative control rows |
|---|---|
| mutillidae-r3-upload.json | 0 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | 0 | 4 | 0 | 1 | metadata_only |

## Advisory applicability review

Source-only advisory triage; no new applicability or exploitability claim.

| CVE | Source | Target | Version / exposure | Severity / confidence | Review decision | Reason / conditions | References / remediation |
|---|---|---|---|---|---|---|---|---|
| CVE-2000-0967 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2000-0967; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2006-3011 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2006-3011; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2022-37454 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2022-37454; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-1218 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-1218; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14177 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14177; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14178 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14178; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14180 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14180; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2025-14181 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2025-14181; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-109618 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-109619 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential | critical / medium | runtime_prerequisite_review_required | Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; Whether the deployment includes a vendor-backported patch; Whether an affected PHP interpreter is deployed and reachable via the assessed endpoint; Whether the vendor has applied a patched build or backported security fix; Whether the relevant vulnerable request-processing condition is reachable | https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619; https://www.php.net/archive/2026.php; Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| CVE-2026-129481 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | critical / low | applicability_review_required | No defined upstream fixed-version rule for PHP branch 8.2; vendor and EOL status require separate investigation;  | https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7; Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
| CVE-2026-17543 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17543; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17544 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17544; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-17545 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-17545; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-6103 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-6103; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-7260 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-7260; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91765 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91765; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91766 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91766; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91767 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91767; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91768 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91768; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-91769 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-91769; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-92842 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-92842; Review vendor advisory and affected releases; apply verified applicable fixes. |
| CVE-2026-93682 | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed | unrated / low | applicability_review_required | NVD discovery only; affected versions and runtime conditions require review;  | https://nvd.nist.gov/vuln/detail/CVE-2026-93682; Review vendor advisory and affected releases; apply verified applicable fixes. |

## Risk review queue

No missing evidence is replaced with an assumed rating.

| Reference | Category | Endpoint | Source | Risk | Required reviews |
|---|---|---|---|---|---|---|
| potential:1 | PHP runtime advisory CVE-2026-109618 | http://192.168.28.130/mutillidae/ | mutillidae-r3-upload.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |
| potential:2 | PHP runtime advisory CVE-2026-109619 | http://192.168.28.130/mutillidae/ | mutillidae-r3-upload.json | provisional_critical | deployment_and_business_impact, validate_finding, effect_evidence, impact_scope |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime advisory CVE-2026-109618 | potential | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | potential | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | upstream_affected_range / potential: Observed version predates upstream fixed release 8.2.35; vendor backports and exploitation prerequisites are unverified; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://192.168.28.130/mutillidae/ | 8.2.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://192.168.28.130/mutillidae/ | Source snapshot: curated=3; discovered=20; freshness=recent; last successful refresh=2026-11-26T14:43:00Z; evaluated=2026-11-27T13:39:40Z | not_established |
| PHP runtime advisory CVE-2026-129481 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: No defined upstream fixed-version rule for PHP branch 8.2; vendor and EOL status require separate investigation; source confidence=low; source references: https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | mutillidae-r3-upload.json | http://192.168.28.130/mutillidae/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| potential:1 | PHP runtime advisory CVE-2026-109618 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| potential:2 | PHP runtime advisory CVE-2026-109619 | critical | provisional_critical | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:3 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:4 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:5 | PHP runtime advisory CVE-2026-129481 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to PHP 8.3.37, 8.4.28, 8.5.13 or a vendor-confirmed fixed backport as appropriate. For an isolated unpatched PHP-FPM deployment, single-request workers can prevent this demonstrated cross-request sequence; this is not a substitute for a patched runtime. |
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

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
