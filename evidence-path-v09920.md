# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.20 | **Generated (UTC):** 2026-11-22T16:10:29Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 5 | Confirmed findings: 1 | Potential findings: 2 | Observations: 8 | Negative controls: 3 | Manual evidence: 0

## Executive summary

Offline review of 5 supplied completed reports: 1 source-confirmed findings, 2 potential findings, 8 observations, 3 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| fi-secure-v095.json | Not specified | Controlled file inclusion | not_observed, not_observed | negative_control:12, negative_control:13 |
| fi-vulnerable-v095.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:1 |
| runtime-path-v09920.json | Not specified | PHP runtime disclosure | observed | observation:7 |
| runtime-path-v09920.json | Not specified | PHP runtime review: Path traversal: canonical directory boundary | observed | observation:8 |
| runtime-path-v09920.json | Not specified | PHP runtime review: File inclusion: fixed identifier allowlist | observed | observation:9 |
| runtime-path-v09920.json | Not specified | PHP runtime review: Synthetic path fixture cleanup | observed | observation:10 |
| runtime-path-v09920.json | Not specified | Assessment coverage | no_reported_findings | observation:11 |
| traversal-positive-v0993.json | Not specified | PHP technology disclosure | potential | potential:2 |
| traversal-positive-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:3 |
| traversal-positive-v0993.json | Not specified | PHP runtime disclosure | observed | observation:4 |
| traversal-positive-v0993.json | Not specified | Controlled path traversal | observed | observation:5 |
| traversal-secure-v0993.json | Not specified | PHP technology disclosure | potential | potential:2 |
| traversal-secure-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:3 |
| traversal-secure-v0993.json | Not specified | PHP runtime disclosure | observed | observation:6 |
| traversal-secure-v0993.json | Not specified | Controlled path traversal | not_observed | negative_control:14 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| potential:3 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:2 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Not specified | Not specified | not-configured |
| fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Not specified | Not specified | not-configured |
| runtime-path-v09920.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | Not specified | Not specified | not-configured |
| traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled local file inclusion canary observed | confirmed | fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | traversal-positive-v0993.json, traversal-secure-v0993.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | traversal-positive-v0993.json, traversal-secure-v0993.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| Controlled path traversal | observed | traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | controlled canary marker observed | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Synthetic directory and identifier policy diagnostic | not_established |
| PHP runtime review: Path traversal: canonical directory boundary | observed | Not specified | local PHP CLI | Inside path accepted=true; sibling path rejected=true | not_established |
| PHP runtime review: File inclusion: fixed identifier allowlist | observed | Not specified | local PHP CLI | Known identifier accepted=true; unknown identifier rejected=true | not_established |
| PHP runtime review: Synthetic path fixture cleanup | observed | Not specified | local PHP CLI | Temporary fixture root removed=true | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/?page=default | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled path traversal | not_observed | traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | bounded controls completed without marker observation | not_established |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Controlled local file inclusion canary observed | medium | medium | source_confirmed | CWE-98 | A05:2025 Injection | Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| potential:2 | PHP technology disclosure | info | provisional_informational | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:3 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| observation:4 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:5 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed | CWE-22 | A01:2025 Broken Access Control | not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:6 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:7 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:8 | PHP runtime review: Path traversal: canonical directory boundary | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Resolve canonical paths and enforce a directory separator boundary before opening files. |
| observation:9 | PHP runtime review: File inclusion: fixed identifier allowlist | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Map approved identifiers to fixed server-side files. |
| observation:10 | PHP runtime review: Synthetic path fixture cleanup | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Keep diagnostic artifacts separate from production data. |
| observation:11 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| negative_control:12 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:13 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:14 | Controlled path traversal | not_rated | not_rated | scoped_non_demonstration | CWE-22 | A01:2025 Broken Access Control | not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy named command fixture non-demonstrations are inferred from source naming and absence of a matching finding; legacy deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither establishes general security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
