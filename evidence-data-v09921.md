# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.21 | **Generated (UTC):** 2026-11-22T16:16:31Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 5 | Confirmed findings: 2 | Potential findings: 2 | Observations: 7 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 5 supplied completed reports: 2 source-confirmed findings, 2 potential findings, 7 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| deser-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| deser-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| deser-secure-v086.json | Not specified | PHP object deserialization | inconclusive | observation:5 |
| deser-vulnerable-v086.json | Not specified | Controlled PHP object instantiation during deserialization | confirmed | confirmed:1 |
| deser-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| deser-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| loose-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| loose-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| loose-secure-v086.json | Not specified | PHP loose comparison bypass | inconclusive | observation:6 |
| loose-vulnerable-v086.json | Not specified | Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | confirmed:2 |
| loose-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| loose-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| runtime-data-v09921.json | Not specified | PHP runtime disclosure | observed | observation:7 |
| runtime-data-v09921.json | Not specified | PHP runtime review: Loose comparison: fixed type controls | observed | observation:8 |
| runtime-data-v09921.json | Not specified | PHP runtime review: Deserialization: fixed data roundtrip | observed | observation:9 |
| runtime-data-v09921.json | Not specified | PHP runtime review: Deserialization: object class restriction | observed | observation:10 |
| runtime-data-v09921.json | Not specified | Assessment coverage | no_reported_findings | observation:11 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Controlled PHP object instantiation during deserialization | medium | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:2 | 1 — Address confirmed finding | Controlled PHP numeric-string loose comparison allows mismatched token | medium | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| potential:4 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:3 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| deser-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| runtime-data-v09921.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled PHP object instantiation during deserialization | confirmed | deser-vulnerable-v086.json | http://127.0.0.1:8080/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated |
| Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | loose-vulnerable-v086.json | http://127.0.0.1:8080/type-juggle-vulnerable.php?token=%5BREDACTED%5D | Workflow matched: verified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | deser-vulnerable-v086.json, deser-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | deser-vulnerable-v086.json, deser-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP object deserialization | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| PHP loose comparison bypass | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Fixed synthetic PHP data policy diagnostic | not_established |
| PHP runtime review: Loose comparison: fixed type controls | observed | Not specified | local PHP CLI | Same-type strict equality=true; different-type strict rejection=true; loose equality=true | not_established |
| PHP runtime review: Deserialization: fixed data roundtrip | observed | Not specified | local PHP CLI | Fixed array roundtrip=true | not_established |
| PHP runtime review: Deserialization: object class restriction | observed | Not specified | local PHP CLI | Fixed object reconstructed only as incomplete class=true | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Controlled PHP object instantiation during deserialization | medium | medium | source_confirmed | CWE-502 | A08:2025 Software or Data Integrity Failures | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated; Not established beyond source evidence | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:2 | Controlled PHP numeric-string loose comparison allows mismatched token | medium | medium | source_confirmed | Not specified | Not specified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass; Not established beyond source evidence | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| potential:3 | PHP technology disclosure | info | provisional_informational | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:4 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| observation:5 | PHP object deserialization | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:6 | PHP loose comparison bypass | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:7 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:8 | PHP runtime review: Loose comparison: fixed type controls | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Use explicit validation and strict comparisons for security-sensitive decisions. |
| observation:9 | PHP runtime review: Deserialization: fixed data roundtrip | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Prefer JSON with explicit schema validation for untrusted data. |
| observation:10 | PHP runtime review: Deserialization: object class restriction | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Avoid unserialize on untrusted input; migrate to validated data formats. |
| observation:11 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy named command fixture non-demonstrations are inferred from source naming and absence of a matching finding; legacy deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither establishes general security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
