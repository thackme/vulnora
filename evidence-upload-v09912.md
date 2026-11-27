# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.12 | **Generated (UTC):** 2026-11-22T14:25:12Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 4 | Confirmed findings: 1 | Potential findings: 4 | Observations: 7 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 4 supplied completed reports: 1 source-confirmed findings, 4 potential findings, 7 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| php-upload-secure.json | Not specified | PHP technology disclosure | potential | potential:4 |
| php-upload-secure.json | Not specified | Potentially exposed phpinfo page | potential | potential:5 |
| php-upload-secure.json | Not specified | Secure upload fixture review | inconclusive | observation:12 |
| php-upload.json | Not specified | Approved harmless upload is publicly retrievable | confirmed | confirmed:1 |
| php-upload.json | Not specified | PHP technology disclosure | potential | potential:4 |
| php-upload.json | Not specified | Potentially exposed phpinfo page | potential | potential:5 |
| upload-form-secure-v09912.json | Not specified | PHP technology disclosure via workflow | potential | potential:3 |
| upload-form-secure-v09912.json | Not specified | PHP version reconciliation | observed | observation:9 |
| upload-form-secure-v09912.json | Not specified | Upload form metadata review | observed | observation:10 |
| upload-form-secure-v09912.json | Not specified | SQL injection | skipped | observation:11 |
| upload-form-vulnerable-v09912.json | Not specified | PHP technology disclosure via workflow | potential | potential:2 |
| upload-form-vulnerable-v09912.json | Not specified | PHP version reconciliation | observed | observation:6 |
| upload-form-vulnerable-v09912.json | Not specified | Upload form metadata review | observed | observation:7 |
| upload-form-vulnerable-v09912.json | Not specified | SQL injection | skipped | observation:8 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Approved harmless upload is publicly retrievable | medium | Store uploads outside the public web root; restrict retrieval through authorization and enforce server-side file policies. |
| potential:5 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:2 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:3 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:4 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| php-upload-secure.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| php-upload.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| upload-form-secure-v09912.json | http://127.0.0.1:8080/upload-secure/ | Not specified | Not specified | not-configured |
| upload-form-vulnerable-v09912.json | http://127.0.0.1:8080/upload-vulnerable/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Approved harmless upload is publicly retrievable | confirmed | php-upload.json | http://127.0.0.1:8080/upload-vulnerable/received/vulnora-proof.txt | Workflow matched: verified | Harmless text upload and retrieval (source-described); executable upload and arbitrary code execution not established |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure via workflow | potential | upload-form-vulnerable-v09912.json | http://127.0.0.1:8080/upload-vulnerable/ | Workflow matched: detected | Not specified |
| PHP technology disclosure via workflow | potential | upload-form-secure-v09912.json | http://127.0.0.1:8080/upload-secure/ | Workflow matched: detected | Not specified |
| PHP technology disclosure | potential | php-upload.json, php-upload-secure.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | php-upload.json, php-upload-secure.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:8080/upload-vulnerable/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:8080/upload-vulnerable/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| SQL injection | skipped | upload-form-vulnerable-v09912.json | http://127.0.0.1:8080/upload-vulnerable/upload.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:8080/upload-secure/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:8080/upload-secure/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| SQL injection | skipped | upload-form-secure-v09912.json | http://127.0.0.1:8080/upload-secure/upload.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| Secure upload fixture review | inconclusive | Not specified | http://127.0.0.1:8080/ | No confirmed upload finding; explicit upload control outcome not retained in legacy report. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Approved harmless upload is publicly retrievable | medium | medium | source_confirmed | Not specified | Not specified | Harmless text upload and retrieval (source-described); executable upload and arbitrary code execution not established; Not established beyond source evidence | Store uploads outside the public web root; restrict retrieval through authorization and enforce server-side file policies. |
| potential:2 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:3 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:4 | PHP technology disclosure | info | provisional_informational | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:5 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| observation:6 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:7 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:8 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:9 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:10 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:11 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:12 | Secure upload fixture review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
