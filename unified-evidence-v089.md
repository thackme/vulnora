# Vulnora: Unified PHP Assessment Evidence Summary

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 16 | Confirmed findings: 8 | Potential findings: 2 | Observations: 0 | Negative controls: 8 | Manual evidence: 1

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| command-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| command-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| dvwa-command-high-v0881.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-command-low-v0881.json | http://192.168.189.128/dvwa/ | low | confirmed_lab_post_command_interpretation | authenticated_verified |
| dvwa-fi-high-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Not specified | Not specified | cookie-supplied-unverified |
| dvwa-fi-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Not specified | Not specified | cookie-supplied-unverified |
| dvwa-high-v085.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-low-v085.json | http://192.168.189.128/dvwa/ | low | confirmed_lab_boolean_sqli | authenticated_verified |
| dvwa-xss-browser-high-v089.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-xss-browser-low-v089.json | http://192.168.189.128/dvwa/ | low | confirmed_browser_xss_execution | authenticated_verified |
| dvwa-xss-high-v086.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-xss-low-v086.json | http://192.168.189.128/dvwa/ | low | raw_html_reflection_observed | authenticated_verified |
| loose-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | confirmed_in_approved_lab | dvwa-low-v085.json | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two matching boolean predicate control sets with stable semantic record digests; see rounds | bounded_boolean_query_influence_demonstrated |
| Reflected HTML injection | confirmed_raw_markup_reflection_in_approved_lab | dvwa-xss-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | two independent inert markup probes were returned unescaped | unescaped_html_markup_reflection_demonstrated |
| Controlled local file inclusion canary observed | confirmed | dvwa-fi-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v086.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |
| Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | loose-vulnerable-v086.json | http://127.0.0.1:8080/type-juggle-vulnerable.php?token=%5BREDACTED%5D | Workflow matched: verified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass |
| Controlled PHP object instantiation during deserialization | confirmed | deser-vulnerable-v086.json | http://127.0.0.1:8080/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated |
| Command injection | confirmed_in_approved_lab | dvwa-command-low-v0881.json | http://192.168.189.128/dvwa/vulnerabilities/exec/ | Two distinct controlled shell separator echo markers returned as complete command-output lines; see probes | bounded_shell_separator_echo_demonstrated |
| Reflected XSS | confirmed_in_approved_lab | dvwa-xss-browser-low-v089.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | two independent event-handler DOM attribute markers observed by Chromium automation with clean baselines | bounded_browser_dom_mutation_demonstrated |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | command-vulnerable-v086.json, command-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json, deser-vulnerable-v086.json, deser-secure-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v086.json, command-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json, deser-vulnerable-v086.json, deser-secure-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

No entries in the supplied reports.

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| DVWA assessment | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two control sets did not both establish stable boolean query influence; no vulnerability claim | not_demonstrated |
| DVWA assessment | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | both independent raw markup probes were not reflected verbatim; no HTML injection or XSS claim | not_demonstrated |
| Controlled file inclusion | not_observed | dvwa-fi-high-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Parameter assessment workflow fi-canary did not observe the configured canary | Not specified |
| Controlled command injection | not_demonstrated_in_secure_fixture | command-secure-v086.json | http://127.0.0.1:8080/ | No matching category-specific confirmed finding in the completed secure-fixture report | Not specified |
| PHP loose comparison bypass | not_demonstrated_in_secure_fixture | loose-secure-v086.json | http://127.0.0.1:8080/ | No matching category-specific confirmed finding in the completed secure-fixture report | Not specified |
| PHP object deserialization | not_demonstrated_in_secure_fixture | deser-secure-v086.json | http://127.0.0.1:8080/ | No matching category-specific confirmed finding in the completed secure-fixture report | Not specified |
| DVWA assessment | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/exec/ | two approved command-output markers were not both observed; no vulnerability claim | not_demonstrated |
| DVWA assessment | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | configured markers did not establish repeatable browser execution; not proof of XSS immunity | not_demonstrated |

## Operator-attested manual evidence (not automated)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Reflected XSS | manual_browser_execution_observed | Not specified | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | Operator-reported marker comparison; evidence reference: REPLACE_WITH_YOUR_LOCAL_SCREENSHOT_PATH | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
