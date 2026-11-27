# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.14 | **Generated (UTC):** 2026-11-22T14:38:50Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 7 | Confirmed findings: 2 | Potential findings: 2 | Observations: 6 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 7 supplied completed reports: 2 source-confirmed findings, 2 potential findings, 6 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| absolute-timeout.json | Not specified | PHP technology disclosure | potential | potential:3 |
| absolute-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| absolute-timeout.json | Not specified | Server-side absolute session timeout policy assessment | observed | observation:5 |
| authorization-decision-report.json | Not specified | PHP technology disclosure | potential | potential:3 |
| authorization-decision-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-insecure | observed | observation:7 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-secure | observed | observation:8 |
| deser-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| deser-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| deser-secure-v086.json | Not specified | PHP object deserialization | inconclusive | observation:9 |
| deser-vulnerable-v086.json | Not specified | Controlled PHP object instantiation during deserialization | confirmed | confirmed:1 |
| deser-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| deser-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| idle-timeout.json | Not specified | PHP technology disclosure | potential | potential:3 |
| idle-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| idle-timeout.json | Not specified | Server-side idle session timeout policy assessment | observed | observation:6 |
| loose-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| loose-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| loose-secure-v086.json | Not specified | PHP loose comparison bypass | inconclusive | observation:10 |
| loose-vulnerable-v086.json | Not specified | Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | confirmed:2 |
| loose-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| loose-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |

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
| absolute-timeout.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| authorization-decision-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| deser-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| idle-timeout.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled PHP object instantiation during deserialization | confirmed | deser-vulnerable-v086.json | http://127.0.0.1:8080/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated |
| Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | loose-vulnerable-v086.json | http://127.0.0.1:8080/type-juggle-vulnerable.php?token=%5BREDACTED%5D | Workflow matched: verified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | absolute-timeout.json, idle-timeout.json, authorization-decision-report.json, deser-vulnerable-v086.json, deser-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | absolute-timeout.json, idle-timeout.json, authorization-decision-report.json, deser-vulnerable-v086.json, deser-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Server-side absolute session timeout policy assessment | observed | absolute-timeout.json | http://127.0.0.1:8080/session-absolute.php | Workflow matched: assessment; source session timeout: absolute; outcome=secure; policy=4s; elapsed=4.006s; HTTP 200 to 401; scoped source control only | not_established |
| Server-side idle session timeout policy assessment | observed | idle-timeout.json | http://127.0.0.1:8080/session-idle.php | Workflow matched: assessment; source session timeout: idle; outcome=secure; policy=2s; elapsed=2.003s; HTTP 200 to 401; scoped source control only | not_established |
| Explicit authorization policy decision for policy-insecure | observed | authorization-decision-report.json | http://127.0.0.1:8080/protected-report-insecure.php | Workflow matched: matched; source policy outcome: violation_candidate; expected access: deny | not_established |
| Explicit authorization policy decision for policy-secure | observed | authorization-decision-report.json | http://127.0.0.1:8080/protected-report.php | Workflow matched: matched; source policy outcome: denied; expected access: deny | not_established |
| PHP object deserialization | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| PHP loose comparison bypass | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |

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
| observation:5 | Server-side absolute session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:6 | Server-side idle session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:7 | Explicit authorization policy decision for policy-insecure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:8 | Explicit authorization policy decision for policy-secure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:9 | PHP object deserialization | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:10 | PHP loose comparison bypass | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy named command fixture non-demonstrations are inferred from source naming and absence of a matching finding; legacy deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither establishes general security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
