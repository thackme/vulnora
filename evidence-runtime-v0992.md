# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.2 | **Generated (UTC):** 2026-11-22T07:16:42Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 0 | Potential findings: 2 | Observations: 3 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 0 source-confirmed findings, 2 potential findings, 3 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| runtime-v0992.json | Not specified | PHP technology disclosure | potential | potential:1 |
| runtime-v0992.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| runtime-v0992.json | Not specified | PHP runtime disclosure | observed | observation:3 |
| runtime-v0992.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:4 |
| runtime-v0992.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:5 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:2 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:1 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| runtime-v0992.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | runtime-v0992.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP"; additional evidence: Workflow matched: detected | Not specified |
| Potentially exposed phpinfo page | potential | runtime-v0992.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version"; additional evidence: Workflow matched: match | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown: Exact PHP patch version not observed; applicability cannot be established | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown: Exact PHP patch version not observed; applicability cannot be established | not_established |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Confidence | CWE | OWASP | Exploitability | Remediation |
|---|---|---|---|---|---|---|---|
| potential:1 | PHP technology disclosure | info | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:2 | Potentially exposed phpinfo page | medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Remove or restrict publicly accessible phpinfo pages. |
| observation:3 | PHP runtime disclosure | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:4 | PHP runtime advisory CVE-2026-109618 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:5 | PHP runtime advisory CVE-2026-109619 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
