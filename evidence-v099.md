# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.0 | **Generated (UTC):** 2026-11-21T23:41:51Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 12 | Confirmed findings: 5 | Potential findings: 2 | Observations: 2 | Negative controls: 6 | Manual evidence: 0

## Executive summary

Offline review of 12 supplied completed reports: 5 source-confirmed findings, 2 potential findings, 2 observations, 6 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| command-secure-v0961.json | Not specified | PHP technology disclosure | potential | potential:6 |
| command-secure-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:7 |
| command-secure-v0961.json | Not specified | Controlled command injection | not_observed | negative_control:12 |
| command-vulnerable-v0961.json | Not specified | Controlled PHP shell metacharacter interpretation in local lab | confirmed | confirmed:2 |
| command-vulnerable-v0961.json | Not specified | PHP technology disclosure | potential | potential:6 |
| command-vulnerable-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:7 |
| dvwa-command-high-v0881.json | high | Command injection | not_demonstrated | negative_control:13 |
| dvwa-command-low-v0881.json | low | Command injection | confirmed_in_approved_lab | confirmed:3 |
| dvwa-high-v085.json | high | SQL injection | not_demonstrated | negative_control:15 |
| dvwa-low-v085.json | low | SQL injection | confirmed_in_approved_lab | confirmed:5 |
| dvwa-traversal-v094.json | Not specified | Controlled path traversal | inconclusive | observation:8 |
| dvwa-xss-browser-high-v089.json | high | Reflected XSS | not_demonstrated | negative_control:14 |
| dvwa-xss-browser-low-v089.json | low | Reflected XSS | confirmed_in_approved_lab | confirmed:4 |
| fi-secure-v095.json | Not specified | Controlled file inclusion | not_observed, not_observed | negative_control:10, negative_control:11 |
| fi-vulnerable-v095.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:1 |
| mutillidae-traversal-v094.json | Not specified | Controlled path traversal | inconclusive | observation:9 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | 1 — Address confirmed finding | Controlled PHP shell metacharacter interpretation in local lab | medium | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:3 | 1 — Address confirmed finding | Command injection | unrated | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| confirmed:4 | 1 — Address confirmed finding | Reflected XSS | unrated | Use context-sensitive output encoding and a restrictive Content Security Policy. |
| confirmed:5 | 1 — Address confirmed finding | SQL injection | unrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| potential:7 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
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
| dvwa-traversal-v094.json | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=include.php | Not specified | Not specified | authenticated_verified_with_cookie |
| dvwa-xss-browser-high-v089.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-xss-browser-low-v089.json | http://192.168.189.128/dvwa/ | low | confirmed_browser_xss_execution | authenticated_verified |
| fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Not specified | Not specified | not-configured |
| fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Not specified | Not specified | not-configured |
| mutillidae-traversal-v094.json | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled local file inclusion canary observed | confirmed | fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v0961.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |
| Command injection | confirmed_in_approved_lab | dvwa-command-low-v0881.json | http://192.168.189.128/dvwa/vulnerabilities/exec/ | Two distinct controlled shell separator echo markers returned as complete command-output lines; see probes | bounded_shell_separator_echo_demonstrated |
| Reflected XSS | confirmed_in_approved_lab | dvwa-xss-browser-low-v089.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | two independent event-handler DOM attribute markers observed by Chromium automation with clean baselines | bounded_browser_dom_mutation_demonstrated |
| SQL injection | confirmed_in_approved_lab | dvwa-low-v085.json | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two matching boolean predicate control sets with stable semantic record digests; see rounds | bounded_boolean_query_influence_demonstrated |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | command-vulnerable-v0961.json, command-secure-v0961.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v0961.json, command-secure-v0961.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled path traversal | inconclusive | dvwa-traversal-v094.json | http://192.168.28.130/dvwa/vulnerabilities/fi/?page=include.php | Parameter assessment workflow generic-path-traversal: not_observed; prerequisite diagnostic absent in legacy report | Not specified |
| Controlled path traversal | inconclusive | mutillidae-traversal-v094.json | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt | Parameter assessment workflow generic-path-traversal: not_observed; prerequisite diagnostic absent in legacy report | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/?page=default | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled command injection | not_observed | command-secure-v0961.json | http://127.0.0.1:8080/command-secure.php | baseline and independent control matched; fixture proof did not match | Not specified |
| Command injection | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/exec/ | two approved command-output markers were not both observed; no vulnerability claim | not_demonstrated |
| Reflected XSS | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | configured markers did not establish repeatable browser execution; not proof of XSS immunity | not_demonstrated |
| SQL injection | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two control sets did not both establish stable boolean query influence; no vulnerability claim | not_demonstrated |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Confidence | CWE | OWASP | Exploitability | Remediation |
|---|---|---|---|---|---|---|---|
| confirmed:1 | Controlled local file inclusion canary observed | medium | source_confirmed | CWE-98 | A05:2025 Injection | Controlled canary file inclusion (source-described); unrestricted access not established | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | Controlled PHP shell metacharacter interpretation in local lab | medium | source_confirmed | CWE-78 | A05:2025 Injection | Fixed harmless shell separator marker (source-described); arbitrary execution not established | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:3 | Command injection | unrated | source_confirmed | CWE-78 | A05:2025 Injection | bounded_shell_separator_echo_demonstrated | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| confirmed:4 | Reflected XSS | unrated | source_confirmed | CWE-79 | A05:2025 Injection | bounded_browser_dom_mutation_demonstrated | Use context-sensitive output encoding and a restrictive Content Security Policy. |
| confirmed:5 | SQL injection | unrated | source_confirmed | CWE-89 | A05:2025 Injection | bounded_boolean_query_influence_demonstrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| potential:6 | PHP technology disclosure | info | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:7 | Potentially exposed phpinfo page | medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Remove or restrict publicly accessible phpinfo pages. |
| observation:8 | Controlled path traversal | not_rated | inconclusive_or_observed | CWE-22 | A01:2025 Broken Access Control | not_established | Not specified |
| observation:9 | Controlled path traversal | not_rated | inconclusive_or_observed | CWE-22 | A01:2025 Broken Access Control | not_established | Not specified |
| negative_control:10 | Controlled file inclusion | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established | Not specified |
| negative_control:11 | Controlled file inclusion | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established | Not specified |
| negative_control:12 | Controlled command injection | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_established | Not specified |
| negative_control:13 | Command injection | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_demonstrated | Not specified |
| negative_control:14 | Reflected XSS | not_rated | scoped_non_demonstration | CWE-79 | A05:2025 Injection | not_demonstrated | Not specified |
| negative_control:15 | SQL injection | not_rated | scoped_non_demonstration | CWE-89 | A05:2025 Injection | not_demonstrated | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
