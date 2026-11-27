# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.4 | **Generated (UTC):** 2026-11-22T07:33:46Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 6 | Confirmed findings: 2 | Potential findings: 2 | Observations: 3 | Negative controls: 4 | Manual evidence: 0

## Executive summary

Offline review of 6 supplied completed reports: 2 source-confirmed findings, 2 potential findings, 3 observations, 4 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| command-secure-v0961.json | Not specified | PHP technology disclosure | potential | potential:3 |
| command-secure-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| command-secure-v0961.json | Not specified | Controlled command injection | not_observed | negative_control:10 |
| command-vulnerable-v0961.json | Not specified | Controlled PHP shell metacharacter interpretation in local lab | confirmed | confirmed:2 |
| command-vulnerable-v0961.json | Not specified | PHP technology disclosure | potential | potential:3 |
| command-vulnerable-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| fi-secure-v095.json | Not specified | Controlled file inclusion | not_observed, not_observed | negative_control:8, negative_control:9 |
| fi-vulnerable-v095.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:1 |
| traversal-positive-v0993.json | Not specified | PHP technology disclosure | potential | potential:3 |
| traversal-positive-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| traversal-positive-v0993.json | Not specified | PHP runtime disclosure | observed | observation:5 |
| traversal-positive-v0993.json | Not specified | Controlled path traversal | observed | observation:6 |
| traversal-secure-v0993.json | Not specified | PHP technology disclosure | potential | potential:3 |
| traversal-secure-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| traversal-secure-v0993.json | Not specified | PHP runtime disclosure | observed | observation:7 |
| traversal-secure-v0993.json | Not specified | Controlled path traversal | not_observed | negative_control:11 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | 1 — Address confirmed finding | Controlled PHP shell metacharacter interpretation in local lab | medium | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| potential:4 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:3 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| command-secure-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| command-vulnerable-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Not specified | Not specified | not-configured |
| fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Not specified | Not specified | not-configured |
| traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | Not specified | Not specified | not-configured |
| traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled local file inclusion canary observed | confirmed | fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v0961.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | command-vulnerable-v0961.json, command-secure-v0961.json, traversal-positive-v0993.json, traversal-secure-v0993.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v0961.json, command-secure-v0961.json, traversal-positive-v0993.json, traversal-secure-v0993.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| Controlled path traversal | observed | traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | controlled canary marker observed | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/?page=default | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled command injection | not_observed | command-secure-v0961.json | http://127.0.0.1:8080/command-secure.php | baseline and independent control matched; fixture proof did not match | Not specified |
| Controlled path traversal | not_observed | traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | bounded controls completed without marker observation | not_established |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Confidence | CWE | OWASP | Exploitability | Remediation |
|---|---|---|---|---|---|---|---|
| confirmed:1 | Controlled local file inclusion canary observed | medium | source_confirmed | CWE-98 | A05:2025 Injection | Controlled canary file inclusion (source-described); unrestricted access not established | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | Controlled PHP shell metacharacter interpretation in local lab | medium | source_confirmed | CWE-78 | A05:2025 Injection | Fixed harmless shell separator marker (source-described); arbitrary execution not established | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| potential:3 | PHP technology disclosure | info | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:4 | Potentially exposed phpinfo page | medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Remove or restrict publicly accessible phpinfo pages. |
| observation:5 | PHP runtime disclosure | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:6 | Controlled path traversal | not_rated | inconclusive_or_observed | CWE-22 | A01:2025 Broken Access Control | not_established | Use fixed file identifiers and enforce canonical path containment. |
| observation:7 | PHP runtime disclosure | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| negative_control:8 | Controlled file inclusion | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established | Not specified |
| negative_control:9 | Controlled file inclusion | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established | Not specified |
| negative_control:10 | Controlled command injection | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_established | Not specified |
| negative_control:11 | Controlled path traversal | not_rated | scoped_non_demonstration | CWE-22 | A01:2025 Broken Access Control | not_established | Use fixed file identifiers and enforce canonical path containment. |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
