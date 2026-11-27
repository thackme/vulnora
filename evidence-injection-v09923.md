# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.23 | **Generated (UTC):** 2026-11-22T16:37:47Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 7 | Confirmed findings: 3 | Potential findings: 4 | Observations: 0 | Negative controls: 3 | Manual evidence: 0

## Executive summary

Offline review of 7 supplied completed reports: 3 source-confirmed findings, 4 potential findings, 0 observations, 3 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| command-secure-v0961.json | Not specified | PHP technology disclosure | potential | potential:6 |
| command-secure-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:7 |
| command-secure-v0961.json | Not specified | Controlled command injection | not_observed | negative_control:9 |
| command-vulnerable-v0961.json | Not specified | Controlled PHP shell metacharacter interpretation in local lab | confirmed | confirmed:2 |
| command-vulnerable-v0961.json | Not specified | PHP technology disclosure | potential | potential:6 |
| command-vulnerable-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:7 |
| dvwa-command-high-v0881.json | high | Command injection | not_demonstrated | negative_control:10 |
| dvwa-command-low-v0881.json | low | Command injection | confirmed_in_approved_lab | confirmed:3 |
| dvwa-high-v085.json | high | SQL injection | not_demonstrated | negative_control:8 |
| dvwa-low-v085.json | low | SQL injection | confirmed_in_approved_lab | confirmed:1 |
| mutillidae-sql-auth-v090.json | Not specified | PHP technology disclosure via workflow | potential | potential:4 |
| mutillidae-sql-auth-v090.json | Not specified | Potential PHP info disclosure via workflow | potential | potential:5 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:2 | 1 — Address confirmed finding | Controlled PHP shell metacharacter interpretation in local lab | medium | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:1 | 1 — Address confirmed finding | SQL injection | unrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| confirmed:3 | 1 — Address confirmed finding | Command injection | unrated | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| potential:5 | 2 — Validate potential finding | Potential PHP info disclosure via workflow | medium | Restrict access to PHP configuration pages |
| potential:7 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:4 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:6 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| command-secure-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| command-vulnerable-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| dvwa-command-high-v0881.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-command-low-v0881.json | http://192.168.189.128/dvwa/ | low | confirmed_lab_post_command_interpretation | authenticated_verified |
| dvwa-high-v085.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-low-v085.json | http://192.168.189.128/dvwa/ | low | confirmed_lab_boolean_sqli | authenticated_verified |
| mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/index.php?page=user-info.php | Not specified | Not specified | authenticated_verified_with_cookie |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | confirmed_in_approved_lab | dvwa-low-v085.json | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two matching boolean predicate control sets with stable semantic record digests; see rounds | bounded_boolean_query_influence_demonstrated |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v0961.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |
| Command injection | confirmed_in_approved_lab | dvwa-command-low-v0881.json | http://192.168.189.128/dvwa/vulnerabilities/exec/ | Two distinct controlled shell separator echo markers returned as complete command-output lines; see probes | bounded_shell_separator_echo_demonstrated |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure via workflow | potential | mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/ | Workflow matched: detected | Not specified |
| Potential PHP info disclosure via workflow | potential | mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/phpinfo.php | Workflow matched: match | Not specified |
| PHP technology disclosure | potential | command-vulnerable-v0961.json, command-secure-v0961.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v0961.json, command-secure-v0961.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

No entries in the supplied reports.

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two control sets did not both establish stable boolean query influence; no vulnerability claim | not_demonstrated |
| Controlled command injection | not_observed | command-secure-v0961.json | http://127.0.0.1:8080/command-secure.php | baseline and independent control matched; fixture proof did not match | Not specified |
| Command injection | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/exec/ | two approved command-output markers were not both observed; no vulnerability claim | not_demonstrated |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | SQL injection | unrated | not_rated | source_confirmed | CWE-89 | A05:2025 Injection | bounded_boolean_query_influence_demonstrated; read-only conditional record-selection behavior demonstrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| confirmed:2 | Controlled PHP shell metacharacter interpretation in local lab | medium | medium | source_confirmed | CWE-78 | A05:2025 Injection | Fixed harmless shell separator marker (source-described); arbitrary execution not established; Not established beyond source evidence | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:3 | Command injection | unrated | not_rated | source_confirmed | CWE-78 | A05:2025 Injection | bounded_shell_separator_echo_demonstrated; Not established beyond source evidence | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| potential:4 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:5 | Potential PHP info disclosure via workflow | medium | provisional_medium | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Restrict access to PHP configuration pages |
| potential:6 | PHP technology disclosure | info | provisional_informational | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:7 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| negative_control:8 | SQL injection | not_rated | not_rated | scoped_non_demonstration | CWE-89 | A05:2025 Injection | not_demonstrated; Not established beyond source evidence | Not specified |
| negative_control:9 | Controlled command injection | not_rated | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:10 | Command injection | not_rated | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_demonstrated; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
