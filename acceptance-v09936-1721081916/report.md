# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.36 | **Generated (UTC):** 2026-11-25T00:18:28Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 0 | Potential findings: 0 | Observations: 1 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 0 source-confirmed findings, 0 potential findings, 1 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| synthetic source.json | Not specified | Assessment coverage | no_reported_findings | observation:1 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| synthetic source.json | http://127.0.0.1/ | Not specified | Not specified | Not specified |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| synthetic source.json | 20f568ca1ec8124aaed6e766b30641009292b069e3f5f6097212ebce2f0c7042 |

| Source | Negative control rows |
|---|---|
| synthetic source.json | 0 |

## Application compatibility metadata

These counts summarize recorded discovery and parameter-assessment metadata, not executed compatibility tests.

| Source | Target | GET forms | POST forms | GET assessments | POST assessments | Scope |
|---|---|---:|---:|---:|---:|---|
| synthetic source.json | http://127.0.0.1/ | 0 | 0 | 0 | 0 | metadata_only |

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
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| observation:1 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
