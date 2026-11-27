# Vulnora: Unified PHP Assessment Evidence Summary

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 4 | Confirmed findings: 2 | Potential findings: 2 | Observations: 0 | Negative controls: 3 | Manual evidence: 0

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| command-secure-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| command-vulnerable-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Not specified | Not specified | not-configured |
| fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled local file inclusion canary observed | confirmed | fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v0961.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | command-vulnerable-v0961.json, command-secure-v0961.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v0961.json, command-secure-v0961.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

No entries in the supplied reports.

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/?page=default | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled command injection | not_observed | command-secure-v0961.json | http://127.0.0.1:8080/command-secure.php | baseline and independent control matched; fixture proof did not match | Not specified |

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
| negative_control:5 | Controlled file inclusion | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established | Not specified |
| negative_control:6 | Controlled file inclusion | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established | Not specified |
| negative_control:7 | Controlled command injection | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_established | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
