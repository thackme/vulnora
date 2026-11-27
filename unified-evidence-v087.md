# Vulnora: Unified PHP Assessment Evidence Summary

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 12 | Confirmed findings: 6 | Potential findings: 12 | Observations: 1 | Negative controls: 2 | Manual evidence: 0

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| command-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| command-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| dvwa-fi-high-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Not specified | Not specified | cookie-supplied-unverified |
| dvwa-fi-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Not specified | Not specified | cookie-supplied-unverified |
| dvwa-high-v085.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-low-v085.json | http://192.168.189.128/dvwa/ | low | confirmed_lab_boolean_sqli | authenticated_verified |
| dvwa-xss-high-v086.json | http://192.168.189.128/dvwa/ | high | not_demonstrated | authenticated_verified |
| dvwa-xss-low-v086.json | http://192.168.189.128/dvwa/ | low | raw_html_reflection_observed | authenticated_verified |
| loose-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| SQL injection | confirmed_in_approved_lab | dvwa-low-v085.json | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two matching boolean predicate control sets with stable semantic record digests; see rounds | bounded_boolean_query_influence_demonstrated |
| Reflected HTML injection | confirmed_raw_markup_reflection_in_approved_lab | dvwa-xss-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | two independent inert markup probes were returned unescaped | unescaped_html_markup_reflection_demonstrated |
| Controlled local file inclusion canary observed | confirmed | dvwa-fi-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Controlled canary matched for GET parameter "page"; marker absent from baseline | Not specified |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v086.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Not specified |
| Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | loose-vulnerable-v086.json | http://127.0.0.1:8080/type-juggle-vulnerable.php?token=%5BREDACTED%5D | Workflow matched: verified | Not specified |
| Controlled PHP object instantiation during deserialization | confirmed | deser-vulnerable-v086.json | http://127.0.0.1:8080/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Not specified |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | command-vulnerable-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure | potential | command-secure-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-secure-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure | potential | loose-vulnerable-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | loose-vulnerable-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure | potential | loose-secure-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | loose-secure-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure | potential | deser-vulnerable-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | deser-vulnerable-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure | potential | deser-secure-v086.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | deser-secure-v086.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Assessment coverage | no_reported_findings | dvwa-fi-high-v086.json | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| DVWA assessment | not_demonstrated | dvwa-high-v085.json | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two control sets did not both establish stable boolean query influence; no vulnerability claim | not_demonstrated |
| DVWA assessment | not_demonstrated | dvwa-xss-high-v086.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | both independent raw markup probes were not reflected verbatim; no HTML injection or XSS claim | not_demonstrated |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
