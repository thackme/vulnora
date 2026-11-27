# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.16 | **Generated (UTC):** 2026-11-22T14:50:52Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 36 | Confirmed findings: 10 | Potential findings: 6 | Observations: 63 | Negative controls: 9 | Manual evidence: 0

## Executive summary

Offline review of 36 supplied completed reports: 10 source-confirmed findings, 6 potential findings, 63 observations, 9 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| absolute-timeout.json | Not specified | PHP technology disclosure | potential | potential:11 |
| absolute-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| absolute-timeout.json | Not specified | Server-side absolute session timeout policy assessment | observed | observation:70 |
| auth-session-v065.json | Not specified | PHP technology disclosure | potential | potential:11 |
| auth-session-v065.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| auth-session-v065.json | Not specified | Approved isolated PHP form login and session observation | observed | observation:63 |
| authorization-decision-report.json | Not specified | PHP technology disclosure | potential | potential:11 |
| authorization-decision-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-insecure | observed | observation:72 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-secure | observed | observation:73 |
| command-secure-v0961.json | Not specified | PHP technology disclosure | potential | potential:11 |
| command-secure-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| command-secure-v0961.json | Not specified | Controlled command injection | not_observed | negative_control:82 |
| command-vulnerable-v0961.json | Not specified | Controlled PHP shell metacharacter interpretation in local lab | confirmed | confirmed:2 |
| command-vulnerable-v0961.json | Not specified | PHP technology disclosure | potential | potential:11 |
| command-vulnerable-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| deser-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| deser-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| deser-secure-v086.json | Not specified | PHP object deserialization | inconclusive | observation:60 |
| deser-vulnerable-v086.json | Not specified | Controlled PHP object instantiation during deserialization | confirmed | confirmed:9 |
| deser-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| deser-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| dvwa-command-high-v0881.json | high | Command injection | not_demonstrated | negative_control:87 |
| dvwa-command-low-v0881.json | low | Command injection | confirmed_in_approved_lab | confirmed:6 |
| dvwa-fi-high-v086.json | Not specified | Controlled file inclusion | not_observed | negative_control:86 |
| dvwa-fi-low-v086.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:5 |
| dvwa-high-v085.json | high | SQL injection | not_demonstrated | negative_control:84 |
| dvwa-low-v085.json | low | SQL injection | confirmed_in_approved_lab | confirmed:3 |
| dvwa-xss-browser-high-v089.json | high | Reflected XSS | not_demonstrated | negative_control:88 |
| dvwa-xss-browser-low-v089.json | low | Reflected XSS | confirmed_in_approved_lab | confirmed:7 |
| dvwa-xss-high-v086.json | high | Reflected XSS | not_demonstrated | negative_control:85 |
| dvwa-xss-low-v086.json | low | Reflected HTML injection | confirmed_raw_markup_reflection_in_approved_lab | confirmed:4 |
| fi-secure-v095.json | Not specified | Controlled file inclusion | not_observed, not_observed | negative_control:80, negative_control:81 |
| fi-vulnerable-v095.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:1 |
| idle-timeout.json | Not specified | PHP technology disclosure | potential | potential:11 |
| idle-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| idle-timeout.json | Not specified | Server-side idle session timeout policy assessment | observed | observation:71 |
| loose-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| loose-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| loose-secure-v086.json | Not specified | PHP loose comparison bypass | inconclusive | observation:59 |
| loose-vulnerable-v086.json | Not specified | Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | confirmed:8 |
| loose-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| loose-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| mutillidae-sql-auth-v090.json | Not specified | PHP technology disclosure via workflow | potential | potential:13 |
| mutillidae-sql-auth-v090.json | Not specified | Potential PHP info disclosure via workflow | potential | potential:14 |
| mutillidae-traversal-v094.json | Not specified | Controlled path traversal | inconclusive | observation:61 |
| php-upload-secure.json | Not specified | PHP technology disclosure | potential | potential:11 |
| php-upload-secure.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| php-upload-secure.json | Not specified | Secure upload fixture review | inconclusive | observation:62 |
| php-upload.json | Not specified | Approved harmless upload is publicly retrievable | confirmed | confirmed:10 |
| php-upload.json | Not specified | PHP technology disclosure | potential | potential:11 |
| php-upload.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| runtime-v09915.json | Not specified | PHP technology disclosure | potential | potential:11 |
| runtime-v09915.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| runtime-v09915.json | Not specified | PHP version reconciliation | observed | observation:20 |
| runtime-v09915.json | Not specified | PHP runtime disclosure | observed | observation:21 |
| runtime-v09915.json | Not specified | PHP configuration: memory_limit | observed | observation:22 |
| runtime-v09915.json | Not specified | PHP configuration: file_uploads | observed | observation:23 |
| runtime-v09915.json | Not specified | PHP configuration: post_max_size | observed | observation:24 |
| runtime-v09915.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:25 |
| runtime-v09915.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:26 |
| runtime-v09915.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:27 |
| runtime-v09915.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:28 |
| runtime-v09915.json | Not specified | PHP configuration: display_errors | observed | observation:29 |
| runtime-v09915.json | Not specified | PHP runtime review: Memory policy | observed | observation:30 |
| runtime-v09915.json | Not specified | PHP runtime review: Multipart and upload policy | observed | observation:31 |
| runtime-v09915.json | Not specified | PHP runtime review: Session upload policy | observed | observation:32 |
| runtime-v09915.json | Not specified | PHP runtime review: CGI configuration policy | not_assessed | observation:33 |
| runtime-v09915.json | Not specified | PHP advisory catalog freshness | observed | observation:34 |
| runtime-v09915.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:35 |
| runtime-v09915.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:36 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:37 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:38 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:39 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:40 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:41 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:42 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:43 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:44 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:45 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:46 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:47 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:48 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:49 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:50 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:51 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:52 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:53 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:54 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:55 |
| runtime-v09915.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:56 |
| runtime-v09915.json | Not specified | SQL injection | skipped, skipped | observation:57, observation:58 |
| session-expiry.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-expiry.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-expiry.json | Not specified | Server session invalidation observation | observed | observation:67 |
| session-issue.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-issue.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-issue.json | Not specified | Server session cookie issuance observation | observed | observation:69 |
| session-report.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-report.json | Not specified | Application-defined marker continuity observation | observed | observation:64 |
| session-report.json | Not specified | Application-defined authentication marker observation | observed | observation:65 |
| session-reuse.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-reuse.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-reuse.json | Not specified | Session reuse denied after logout | observed | observation:68 |
| session-rotation.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-rotation.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-rotation.json | Not specified | Session identifier rotation after lab login | observed | observation:66 |
| traversal-positive-v0993.json | Not specified | PHP technology disclosure | potential | potential:11 |
| traversal-positive-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| traversal-positive-v0993.json | Not specified | PHP runtime disclosure | observed | observation:17 |
| traversal-positive-v0993.json | Not specified | Controlled path traversal | observed | observation:18 |
| traversal-secure-v0993.json | Not specified | PHP technology disclosure | potential | potential:11 |
| traversal-secure-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| traversal-secure-v0993.json | Not specified | PHP runtime disclosure | observed | observation:19 |
| traversal-secure-v0993.json | Not specified | Controlled path traversal | not_observed | negative_control:83 |
| upload-form-secure-v09912.json | Not specified | PHP technology disclosure via workflow | potential | potential:16 |
| upload-form-secure-v09912.json | Not specified | PHP version reconciliation | observed | observation:77 |
| upload-form-secure-v09912.json | Not specified | Upload form metadata review | observed | observation:78 |
| upload-form-secure-v09912.json | Not specified | SQL injection | skipped | observation:79 |
| upload-form-vulnerable-v09912.json | Not specified | PHP technology disclosure via workflow | potential | potential:15 |
| upload-form-vulnerable-v09912.json | Not specified | PHP version reconciliation | observed | observation:74 |
| upload-form-vulnerable-v09912.json | Not specified | Upload form metadata review | observed | observation:75 |
| upload-form-vulnerable-v09912.json | Not specified | SQL injection | skipped | observation:76 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | 1 — Address confirmed finding | Controlled PHP shell metacharacter interpretation in local lab | medium | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:5 | 1 — Address confirmed finding | Controlled local file inclusion canary observed | medium | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:8 | 1 — Address confirmed finding | Controlled PHP numeric-string loose comparison allows mismatched token | medium | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| confirmed:9 | 1 — Address confirmed finding | Controlled PHP object instantiation during deserialization | medium | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:10 | 1 — Address confirmed finding | Approved harmless upload is publicly retrievable | medium | Store uploads outside the public web root; restrict retrieval through authorization and enforce server-side file policies. |
| confirmed:3 | 1 — Address confirmed finding | SQL injection | unrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| confirmed:4 | 1 — Address confirmed finding | Reflected HTML injection | unrated | Contextually encode untrusted output and use templating with automatic HTML escaping |
| confirmed:6 | 1 — Address confirmed finding | Command injection | unrated | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| confirmed:7 | 1 — Address confirmed finding | Reflected XSS | unrated | Use context-sensitive output encoding and a restrictive Content Security Policy. |
| potential:12 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:14 | 2 — Validate potential finding | Potential PHP info disclosure via workflow | medium | Restrict access to PHP configuration pages |
| potential:11 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:13 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:15 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |
| potential:16 | 2 — Validate potential finding | PHP technology disclosure via workflow | info | Disable unnecessary expose_php headers in production |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| absolute-timeout.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| auth-session-v065.json | http://127.0.0.1:8080/ | Not specified | Not specified | isolated_workflow_session_verified |
| authorization-decision-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| command-secure-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| command-vulnerable-v0961.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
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
| fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Not specified | Not specified | not-configured |
| fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Not specified | Not specified | not-configured |
| idle-timeout.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/index.php?page=user-info.php | Not specified | Not specified | authenticated_verified_with_cookie |
| mutillidae-traversal-v094.json | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt | Not specified | Not specified | not-configured |
| php-upload-secure.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| php-upload.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| runtime-v09915.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| session-expiry.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| session-issue.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| session-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | cookie-supplied-unverified |
| session-reuse.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| session-rotation.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | Not specified | Not specified | not-configured |
| traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | Not specified | Not specified | not-configured |
| upload-form-secure-v09912.json | http://127.0.0.1:8080/upload-secure/ | Not specified | Not specified | not-configured |
| upload-form-vulnerable-v09912.json | http://127.0.0.1:8080/upload-vulnerable/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled local file inclusion canary observed | confirmed | fi-vulnerable-v095.json | http://127.0.0.1:8080/fi/ | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Controlled PHP shell metacharacter interpretation in local lab | confirmed | command-vulnerable-v0961.json | http://127.0.0.1:8080/command-vulnerable.php?input=%5BREDACTED%5D | Workflow matched: verified | Fixed harmless shell separator marker (source-described); arbitrary execution not established |
| SQL injection | confirmed_in_approved_lab | dvwa-low-v085.json | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two matching boolean predicate control sets with stable semantic record digests; see rounds | bounded_boolean_query_influence_demonstrated |
| Reflected HTML injection | confirmed_raw_markup_reflection_in_approved_lab | dvwa-xss-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | two independent inert markup probes were returned unescaped | unescaped_html_markup_reflection_demonstrated |
| Controlled local file inclusion canary observed | confirmed | dvwa-fi-low-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Controlled canary matched for GET parameter "page"; marker absent from baseline | Controlled canary file inclusion (source-described); unrestricted access not established |
| Command injection | confirmed_in_approved_lab | dvwa-command-low-v0881.json | http://192.168.189.128/dvwa/vulnerabilities/exec/ | Two distinct controlled shell separator echo markers returned as complete command-output lines; see probes | bounded_shell_separator_echo_demonstrated |
| Reflected XSS | confirmed_in_approved_lab | dvwa-xss-browser-low-v089.json | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | two independent event-handler DOM attribute markers observed by Chromium automation with clean baselines | bounded_browser_dom_mutation_demonstrated |
| Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | loose-vulnerable-v086.json | http://127.0.0.1:8080/type-juggle-vulnerable.php?token=%5BREDACTED%5D | Workflow matched: verified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass |
| Controlled PHP object instantiation during deserialization | confirmed | deser-vulnerable-v086.json | http://127.0.0.1:8080/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated |
| Approved harmless upload is publicly retrievable | confirmed | php-upload.json | http://127.0.0.1:8080/upload-vulnerable/received/vulnora-proof.txt | Workflow matched: verified | Harmless text upload and retrieval (source-described); executable upload and arbitrary code execution not established |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | command-vulnerable-v0961.json, command-secure-v0961.json, traversal-positive-v0993.json, traversal-secure-v0993.json, runtime-v09915.json, loose-vulnerable-v086.json, loose-secure-v086.json, deser-vulnerable-v086.json, deser-secure-v086.json, php-upload.json, php-upload-secure.json, auth-session-v065.json, session-report.json, session-rotation.json, session-expiry.json, session-reuse.json, session-issue.json, absolute-timeout.json, idle-timeout.json, authorization-decision-report.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v0961.json, command-secure-v0961.json, traversal-positive-v0993.json, traversal-secure-v0993.json, runtime-v09915.json, loose-vulnerable-v086.json, loose-secure-v086.json, deser-vulnerable-v086.json, deser-secure-v086.json, php-upload.json, php-upload-secure.json, auth-session-v065.json, session-report.json, session-rotation.json, session-expiry.json, session-reuse.json, session-issue.json, absolute-timeout.json, idle-timeout.json, authorization-decision-report.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure via workflow | potential | mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/ | Workflow matched: detected | Not specified |
| Potential PHP info disclosure via workflow | potential | mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/phpinfo.php | Workflow matched: match | Not specified |
| PHP technology disclosure via workflow | potential | upload-form-vulnerable-v09912.json | http://127.0.0.1:8080/upload-vulnerable/ | Workflow matched: detected | Not specified |
| PHP technology disclosure via workflow | potential | upload-form-secure-v09912.json | http://127.0.0.1:8080/upload-secure/ | Workflow matched: detected | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| Controlled path traversal | observed | traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | controlled canary marker observed | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:8080/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server; CGI/FastCGI deployment not indicated by disclosed SAPI; other deployments and runtime conditions remain unverified. | not_established |
| PHP configuration: memory_limit | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=128M; master=128M | not_established |
| PHP configuration: file_uploads | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: post_max_size | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=8M; master=8M | not_established |
| PHP configuration: upload_max_filesize | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=2M; master=2M | not_established |
| PHP configuration: session.upload_progress.enabled | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: session.upload_progress.cleanup | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP configuration: cgi.force_redirect | not_assessed | Not specified | http://127.0.0.1:8080/phpinfo.php | Configuration value not established | not_established |
| PHP configuration: display_errors | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Disclosed local=on; master=on | not_established |
| PHP runtime review: Memory policy | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: Multipart and upload policy | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: Session upload policy | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | Required configuration disclosures were observed; operational review remains pending. | not_established |
| PHP runtime review: CGI configuration policy | not_assessed | Not specified | http://127.0.0.1:8080/phpinfo.php | One or more required configuration disclosures are missing. | not_established |
| PHP advisory catalog freshness | observed | Not specified | http://127.0.0.1:8080/ | Source snapshot: curated=2; discovered=20; freshness=recent; last successful refresh=2026-11-22T14:44:31Z; evaluated=2026-11-22T14:44:46Z | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | runtime-v09915.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| SQL injection | skipped | runtime-v09915.json | http://127.0.0.1:8080/echo.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| SQL injection | skipped | runtime-v09915.json | http://127.0.0.1:8080/dynamic-parameters.php?search=1 | requires -active | Not specified |
| PHP loose comparison bypass | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| PHP object deserialization | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| Controlled path traversal | inconclusive | mutillidae-traversal-v094.json | http://192.168.28.130/mutillidae/index.php?page=document-viewer.php&PathToDocument=robots.txt | Parameter assessment workflow generic-path-traversal: not_observed; required completed-source diagnostic or binding not established | not_established |
| Secure upload fixture review | inconclusive | Not specified | http://127.0.0.1:8080/ | No confirmed upload finding; explicit upload control outcome not retained in legacy report. | Not specified |
| Approved isolated PHP form login and session observation | observed | auth-session-v065.json | http://127.0.0.1:8080/auth-session/protected.php | Workflow matched: authenticated | not_established |
| Application-defined marker continuity observation | observed | session-report.json | http://127.0.0.1:8080/session-proof.php | Workflow matched: observed | not_established |
| Application-defined authentication marker observation | observed | session-report.json | http://127.0.0.1:8080/session-proof.php | Workflow matched: observed | not_established |
| Session identifier rotation after lab login | observed | session-rotation.json | http://127.0.0.1:8080/session-rotation.php | Workflow matched: observed | not_established |
| Server session invalidation observation | observed | session-expiry.json | http://127.0.0.1:8080/session-lifecycle.php | Workflow matched: observed | not_established |
| Session reuse denied after logout | observed | session-reuse.json | http://127.0.0.1:8080/session-lifecycle.php | Workflow matched: observed | not_established |
| Server session cookie issuance observation | observed | session-issue.json | http://127.0.0.1:8080/session-lifecycle.php | Workflow matched: observed | not_established |
| Server-side absolute session timeout policy assessment | observed | absolute-timeout.json | http://127.0.0.1:8080/session-absolute.php | Workflow matched: assessment; source session timeout: absolute; outcome=secure; policy=4s; elapsed=4.006s; HTTP 200 to 401; scoped source control only | not_established |
| Server-side idle session timeout policy assessment | observed | idle-timeout.json | http://127.0.0.1:8080/session-idle.php | Workflow matched: assessment; source session timeout: idle; outcome=secure; policy=2s; elapsed=2.003s; HTTP 200 to 401; scoped source control only | not_established |
| Explicit authorization policy decision for policy-insecure | observed | authorization-decision-report.json | http://127.0.0.1:8080/protected-report-insecure.php | Workflow matched: matched; source policy outcome: violation_candidate; expected access: deny | not_established |
| Explicit authorization policy decision for policy-secure | observed | authorization-decision-report.json | http://127.0.0.1:8080/protected-report.php | Workflow matched: matched; source policy outcome: denied; expected access: deny | not_established |
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:8080/upload-vulnerable/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:8080/upload-vulnerable/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| SQL injection | skipped | upload-form-vulnerable-v09912.json | http://127.0.0.1:8080/upload-vulnerable/upload.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| PHP version reconciliation | observed | Not specified | http://127.0.0.1:8080/upload-secure/ | 8.5.12: Consistent exact self-reported PHP version; vendor patch status and runtime prerequisites remain unverified. | not_established |
| Upload form metadata review | observed | Not specified | http://127.0.0.1:8080/upload-secure/upload.php | Enabled named file input in a POST multipart form; submission and server-side policy not tested. | not_established |
| SQL injection | skipped | upload-form-secure-v09912.json | http://127.0.0.1:8080/upload-secure/upload.php | POST form requires a separately approved generic SQL POST workflow | Not specified |

## Negative controls and non-demonstrations

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/ | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled file inclusion | not_observed | fi-secure-v095.json | http://127.0.0.1:8080/fi-secure/?page=default | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Controlled command injection | not_observed | command-secure-v0961.json | http://127.0.0.1:8080/command-secure.php | baseline and independent control matched; fixture proof did not match | Not specified |
| Controlled path traversal | not_observed | traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | bounded controls completed without marker observation | not_established |
| SQL injection | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/sqli/ | two control sets did not both establish stable boolean query influence; no vulnerability claim | not_demonstrated |
| Reflected XSS | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | both independent raw markup probes were not reflected verbatim; no HTML injection or XSS claim | not_demonstrated |
| Controlled file inclusion | not_observed | dvwa-fi-high-v086.json | http://192.168.189.128/dvwa/vulnerabilities/fi/?page=include.php | Parameter assessment workflow fi-canary: not_observed | Not specified |
| Command injection | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/exec/ | two approved command-output markers were not both observed; no vulnerability claim | not_demonstrated |
| Reflected XSS | not_demonstrated | Not specified | http://192.168.189.128/dvwa/vulnerabilities/xss_r/ | configured markers did not establish repeatable browser execution; not proof of XSS immunity | not_demonstrated |

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Controlled local file inclusion canary observed | medium | medium | source_confirmed | CWE-98 | A05:2025 Injection | Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | Controlled PHP shell metacharacter interpretation in local lab | medium | medium | source_confirmed | CWE-78 | A05:2025 Injection | Fixed harmless shell separator marker (source-described); arbitrary execution not established; Not established beyond source evidence | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:3 | SQL injection | unrated | not_rated | source_confirmed | CWE-89 | A05:2025 Injection | bounded_boolean_query_influence_demonstrated; read-only conditional record-selection behavior demonstrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| confirmed:4 | Reflected HTML injection | unrated | not_rated | source_confirmed | Not specified | Not specified | unescaped_html_markup_reflection_demonstrated; Not established beyond source evidence | Contextually encode untrusted output and use templating with automatic HTML escaping |
| confirmed:5 | Controlled local file inclusion canary observed | medium | medium | source_confirmed | CWE-98 | A05:2025 Injection | Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:6 | Command injection | unrated | not_rated | source_confirmed | CWE-78 | A05:2025 Injection | bounded_shell_separator_echo_demonstrated; Not established beyond source evidence | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| confirmed:7 | Reflected XSS | unrated | not_rated | source_confirmed | CWE-79 | A05:2025 Injection | bounded_browser_dom_mutation_demonstrated; Not established beyond source evidence | Use context-sensitive output encoding and a restrictive Content Security Policy. |
| confirmed:8 | Controlled PHP numeric-string loose comparison allows mismatched token | medium | medium | source_confirmed | Not specified | Not specified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass; Not established beyond source evidence | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| confirmed:9 | Controlled PHP object instantiation during deserialization | medium | medium | source_confirmed | CWE-502 | A08:2025 Software or Data Integrity Failures | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated; Not established beyond source evidence | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:10 | Approved harmless upload is publicly retrievable | medium | medium | source_confirmed | Not specified | Not specified | Harmless text upload and retrieval (source-described); executable upload and arbitrary code execution not established; Not established beyond source evidence | Store uploads outside the public web root; restrict retrieval through authorization and enforce server-side file policies. |
| potential:11 | PHP technology disclosure | info | provisional_informational | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:12 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| potential:13 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:14 | Potential PHP info disclosure via workflow | medium | provisional_medium | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Restrict access to PHP configuration pages |
| potential:15 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:16 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required | Not specified | Not specified | not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| observation:17 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:18 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed | CWE-22 | A01:2025 Broken Access Control | not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:19 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:20 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:21 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:22 | PHP configuration: memory_limit | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:23 | PHP configuration: file_uploads | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:24 | PHP configuration: post_max_size | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:25 | PHP configuration: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:26 | PHP configuration: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:27 | PHP configuration: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:28 | PHP configuration: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:29 | PHP configuration: display_errors | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:30 | PHP runtime review: Memory policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review resource limits and vendor security updates with the administrator. |
| observation:31 | PHP runtime review: Multipart and upload policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review upload size and content policies; validate using approved benign fixtures. |
| observation:32 | PHP runtime review: Session upload policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review session cleanup and isolation configuration with the administrator. |
| observation:33 | PHP runtime review: CGI configuration policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review deployment configuration and vendor security guidance. |
| observation:34 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:35 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:36 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:37 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:42 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:43 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:44 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:45 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:46 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:47 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:48 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:49 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:50 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:51 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:52 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:53 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:54 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:55 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:56 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:57 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:58 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:59 | PHP loose comparison bypass | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:60 | PHP object deserialization | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:61 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed | CWE-22 | A01:2025 Broken Access Control | not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:62 | Secure upload fixture review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:63 | Approved isolated PHP form login and session observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | No remediation inferred from a session demonstration. |
| observation:64 | Application-defined marker continuity observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable; diagnostic observation only. |
| observation:65 | Application-defined authentication marker observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable; diagnostic observation only. |
| observation:66 | Session identifier rotation after lab login | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to local test fixture. |
| observation:67 | Server session invalidation observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to the local session fixture. |
| observation:68 | Session reuse denied after logout | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to local test fixture. |
| observation:69 | Server session cookie issuance observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to the local session fixture. |
| observation:70 | Server-side absolute session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:71 | Server-side idle session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:72 | Explicit authorization policy decision for policy-insecure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:73 | Explicit authorization policy decision for policy-secure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:74 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:75 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:76 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:77 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:78 | Upload form metadata review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review server-side file type and size allowlists, generated filenames, storage outside public web roots and authorized retrieval. |
| observation:79 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:80 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:81 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:82 | Controlled command injection | not_rated | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:83 | Controlled path traversal | not_rated | not_rated | scoped_non_demonstration | CWE-22 | A01:2025 Broken Access Control | not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| negative_control:84 | SQL injection | not_rated | not_rated | scoped_non_demonstration | CWE-89 | A05:2025 Injection | not_demonstrated; Not established beyond source evidence | Not specified |
| negative_control:85 | Reflected XSS | not_rated | not_rated | scoped_non_demonstration | CWE-79 | A05:2025 Injection | not_demonstrated; Not established beyond source evidence | Not specified |
| negative_control:86 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration | CWE-98 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| negative_control:87 | Command injection | not_rated | not_rated | scoped_non_demonstration | CWE-78 | A05:2025 Injection | not_demonstrated; Not established beyond source evidence | Not specified |
| negative_control:88 | Reflected XSS | not_rated | not_rated | scoped_non_demonstration | CWE-79 | A05:2025 Injection | not_demonstrated; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy named command fixture non-demonstrations are inferred from source naming and absence of a matching finding; legacy deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither establishes general security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
