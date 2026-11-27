# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.28 | **Generated (UTC):** 2026-11-22T17:35:25Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 34 | Confirmed findings: 10 | Potential findings: 4 | Observations: 43 | Negative controls: 9 | Manual evidence: 0

## Executive summary

Offline review of 34 supplied completed reports: 10 source-confirmed findings, 4 potential findings, 43 observations, 9 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| absolute-timeout.json | Not specified | PHP technology disclosure | potential | potential:11 |
| absolute-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| absolute-timeout.json | Not specified | Server-side absolute session timeout policy assessment | observed | observation:54 |
| auth-session-v065.json | Not specified | PHP technology disclosure | potential | potential:11 |
| auth-session-v065.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| auth-session-v065.json | Not specified | Approved isolated PHP form login and session observation | observed | observation:47 |
| authorization-decision-report.json | Not specified | PHP technology disclosure | potential | potential:11 |
| authorization-decision-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-insecure | observed | observation:56 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-secure | observed | observation:57 |
| command-secure-v0961.json | Not specified | PHP technology disclosure | potential | potential:11 |
| command-secure-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| command-secure-v0961.json | Not specified | Controlled command injection | not_observed | negative_control:60 |
| command-vulnerable-v0961.json | Not specified | Controlled PHP shell metacharacter interpretation in local lab | confirmed | confirmed:2 |
| command-vulnerable-v0961.json | Not specified | PHP technology disclosure | potential | potential:11 |
| command-vulnerable-v0961.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| deser-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| deser-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| deser-secure-v086.json | Not specified | PHP object deserialization | inconclusive | observation:44 |
| deser-vulnerable-v086.json | Not specified | Controlled PHP object instantiation during deserialization | confirmed | confirmed:9 |
| deser-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| deser-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| dvwa-command-high-v0881.json | high | Command injection | not_demonstrated | negative_control:65 |
| dvwa-command-low-v0881.json | low | Command injection | confirmed_in_approved_lab | confirmed:6 |
| dvwa-fi-high-v086.json | Not specified | Controlled file inclusion | not_observed | negative_control:64 |
| dvwa-fi-low-v086.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:5 |
| dvwa-high-v085.json | high | SQL injection | not_demonstrated | negative_control:62 |
| dvwa-low-v085.json | low | SQL injection | confirmed_in_approved_lab | confirmed:3 |
| dvwa-xss-browser-high-v089.json | high | Reflected XSS | not_demonstrated | negative_control:66 |
| dvwa-xss-browser-low-v089.json | low | Reflected XSS | confirmed_in_approved_lab | confirmed:7 |
| dvwa-xss-high-v086.json | high | Reflected XSS | not_demonstrated | negative_control:63 |
| dvwa-xss-low-v086.json | low | Reflected HTML injection | confirmed_raw_markup_reflection_in_approved_lab | confirmed:4 |
| fi-secure-v095.json | Not specified | Controlled file inclusion | not_observed, not_observed | negative_control:58, negative_control:59 |
| fi-vulnerable-v095.json | Not specified | Controlled local file inclusion canary observed | confirmed | confirmed:1 |
| idle-timeout.json | Not specified | PHP technology disclosure | potential | potential:11 |
| idle-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| idle-timeout.json | Not specified | Server-side idle session timeout policy assessment | observed | observation:55 |
| loose-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| loose-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| loose-secure-v086.json | Not specified | PHP loose comparison bypass | inconclusive | observation:43 |
| loose-vulnerable-v086.json | Not specified | Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | confirmed:8 |
| loose-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:11 |
| loose-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| mutillidae-sql-auth-v090.json | Not specified | PHP technology disclosure via workflow | potential | potential:13 |
| mutillidae-sql-auth-v090.json | Not specified | Potential PHP info disclosure via workflow | potential | potential:14 |
| mutillidae-traversal-v094.json | Not specified | Controlled path traversal | inconclusive | observation:45 |
| php-upload-secure.json | Not specified | PHP technology disclosure | potential | potential:11 |
| php-upload-secure.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| php-upload-secure.json | Not specified | Secure upload fixture review | inconclusive | observation:46 |
| php-upload.json | Not specified | Approved harmless upload is publicly retrievable | confirmed | confirmed:10 |
| php-upload.json | Not specified | PHP technology disclosure | potential | potential:11 |
| php-upload.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| runtime-v0992.json | Not specified | PHP technology disclosure | potential | potential:11 |
| runtime-v0992.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| runtime-v0992.json | Not specified | PHP runtime disclosure | observed | observation:18 |
| runtime-v0992.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:19 |
| runtime-v0992.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:20 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:21 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:22 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:23 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:24 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:25 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:26 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:27 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:28 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:29 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:30 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:31 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:32 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:33 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:34 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:35 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:36 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:37 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:38 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:39 |
| runtime-v0992.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:40 |
| runtime-v0992.json | Not specified | SQL injection | skipped, skipped | observation:41, observation:42 |
| session-expiry.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-expiry.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-expiry.json | Not specified | Server session invalidation observation | observed | observation:51 |
| session-issue.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-issue.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-issue.json | Not specified | Server session cookie issuance observation | observed | observation:53 |
| session-report.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-report.json | Not specified | Application-defined marker continuity observation | observed | observation:48 |
| session-report.json | Not specified | Application-defined authentication marker observation | observed | observation:49 |
| session-reuse.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-reuse.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-reuse.json | Not specified | Session reuse denied after logout | observed | observation:52 |
| session-rotation.json | Not specified | PHP technology disclosure | potential | potential:11 |
| session-rotation.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| session-rotation.json | Not specified | Session identifier rotation after lab login | observed | observation:50 |
| traversal-positive-v0993.json | Not specified | PHP technology disclosure | potential | potential:11 |
| traversal-positive-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| traversal-positive-v0993.json | Not specified | PHP runtime disclosure | observed | observation:15 |
| traversal-positive-v0993.json | Not specified | Controlled path traversal | observed | observation:16 |
| traversal-secure-v0993.json | Not specified | PHP technology disclosure | potential | potential:11 |
| traversal-secure-v0993.json | Not specified | Potentially exposed phpinfo page | potential | potential:12 |
| traversal-secure-v0993.json | Not specified | PHP runtime disclosure | observed | observation:17 |
| traversal-secure-v0993.json | Not specified | Controlled path traversal | not_observed | negative_control:61 |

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
| runtime-v0992.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| session-expiry.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| session-issue.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| session-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | cookie-supplied-unverified |
| session-reuse.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| session-rotation.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | Not specified | Not specified | not-configured |
| traversal-secure-v0993.json | http://127.0.0.1:8080/traversal-secure.php?file=readme.txt | Not specified | Not specified | not-configured |

## Evidence integrity review

Confirmed rows needing severity review: 4. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| absolute-timeout.json | 8631ef35b564824066bd20e5dd471983e45a5d2699fca0c958bdb0e715a75f34 |
| auth-session-v065.json | 5665834f23e03cbd66e0081c80f5ffbbc6f1ccccfd43683f1aad2c44fe1d888b |
| authorization-decision-report.json | 230d76c4577e79e7b02c4b2c9381ddf926f326853bb8b220e1985637b3f54c50 |
| command-secure-v0961.json | 1af5956086760d6db20c2354cce458a49976c336affd1602459798740c925f98 |
| command-vulnerable-v0961.json | 1d2d9a7125c8c4e83a6018287e67eda100b9a644de2d550083cb921dacd839a2 |
| deser-secure-v086.json | b9010cbcb405da2aa3ca7dc4d0ae785a23a6b3fe12b94bf404d38118ffdb1c9d |
| deser-vulnerable-v086.json | d78afeb1021bf13b5307907c5fe6dc0355bb38cc4c77647e604225594de00f70 |
| dvwa-command-high-v0881.json | 6dd25864506818e48b6bd3b3c356d288b87fa00f1f959f770d63b27811b644d0 |
| dvwa-command-low-v0881.json | 5768e7f769f01531bafbe6c32f38871a15e39ace37b18140d80b103264eb58c2 |
| dvwa-fi-high-v086.json | 97e16b249180022e8c327a48419c83afdadb099ab787bebdeb4f312e0e56203a |
| dvwa-fi-low-v086.json | 789cb6bfafb79e61b0be579024bb685f432be2f296ce020114b8e1f58f54b0d3 |
| dvwa-high-v085.json | ef640c49ee674502103da12c2b882c67e0b7020146332d6ab02a8bf97da92265 |
| dvwa-low-v085.json | 297e2e574016ec5ec52130eff8a07350a19e3d0693690e4120cf6e1b342c84ab |
| dvwa-xss-browser-high-v089.json | bb8dc681d94d415f43a440ede1c791961db707f3da20ff82a2a99d622af97658 |
| dvwa-xss-browser-low-v089.json | c25ab0718958729656ad0e1694df40131704b01b7f3e376c0c6c34c2011e4cef |
| dvwa-xss-high-v086.json | 8969c9d0208be6dbb14f3791dfe21e4d529463bfd3dc43c271d3ed8347acb768 |
| dvwa-xss-low-v086.json | 9ba06bcc86292e063dee0f2e250f81ef75b47f31b42aeb0536ec5e6d74f6aabd |
| fi-secure-v095.json | 0a3537ff79913fa209e842f6acd62fd49fcb75244d48ae734151306ed577cfd5 |
| fi-vulnerable-v095.json | 4c0ae97fb2051c97135b3bb4ae85a41f1d6b6ce7ac833cb941b016d64e57f61a |
| idle-timeout.json | c62bcd754b04e936e98298c6d2b457f39062e48eb5285f91211d5710c58bb385 |
| loose-secure-v086.json | 6482cca7f10d161c9c5d59c7fe246f9fd710487f044289011bb7b0cfddecb284 |
| loose-vulnerable-v086.json | a586ca53d930f59a14fa484ee21613cb7ae357ecad895f20e7668a287eabc444 |
| mutillidae-sql-auth-v090.json | 2a2e101b1bf0924a5d4c5112e31d7925caf61a3aaf7e55dc2536865dcd6908ee |
| mutillidae-traversal-v094.json | 25873051dfdaa8345f1c3926d0ce3fe7c20dc6dca6db670a0de1705bb0f384be |
| php-upload-secure.json | 6c51cc9dcfa87c3160e30c292fb9f6dba22c5fed5a956163ec85287519400769 |
| php-upload.json | 14a4c120b45fbd9503603e630ac52ff625d40009c07e252867c65c11c756f2b1 |
| runtime-v0992.json | e92c03d2f2468348fae4f9cdf254daf39cb27cf5ffd158c90fd34fd4505c4c41 |
| session-expiry.json | f93fc1153e4022cb1994c19f8e40f0fc00acb3555970756920376d749efdff6c |
| session-issue.json | 9aaaedb13f5c771b0aa728b799a3045f2ee4619a1e4ab6d80a2cc33d124593c6 |
| session-report.json | 8813d8d56431bbc01af6c3b799a457dd9c4c64ad09b9d97471f54137d8928bd4 |
| session-reuse.json | ebcec71f67f60684ea707ac97ec97b72853f79a2c0dd3751698c6e0dcf89c0e5 |
| session-rotation.json | 06702865c8d3f9af74a9e0d6bb9ce4fb409d2512ef213f741f9ce860d162ab88 |
| traversal-positive-v0993.json | 5db65b32b65d8d0cf9c57b89f792ae291a2ea5a394a2aedff262786dfb7ee114 |
| traversal-secure-v0993.json | 1aadee17cb40d486910ca67cab01fc088ff8c6973b9ab03ffe2e88d695e54006 |

| Source | Negative control rows |
|---|---|
| absolute-timeout.json | 0 |
| auth-session-v065.json | 0 |
| authorization-decision-report.json | 0 |
| command-secure-v0961.json | 1 |
| command-vulnerable-v0961.json | 0 |
| deser-secure-v086.json | 0 |
| deser-vulnerable-v086.json | 0 |
| dvwa-command-high-v0881.json | 1 |
| dvwa-command-low-v0881.json | 0 |
| dvwa-fi-high-v086.json | 1 |
| dvwa-fi-low-v086.json | 0 |
| dvwa-high-v085.json | 1 |
| dvwa-low-v085.json | 0 |
| dvwa-xss-browser-high-v089.json | 1 |
| dvwa-xss-browser-low-v089.json | 0 |
| dvwa-xss-high-v086.json | 1 |
| dvwa-xss-low-v086.json | 0 |
| fi-secure-v095.json | 2 |
| fi-vulnerable-v095.json | 0 |
| idle-timeout.json | 0 |
| loose-secure-v086.json | 0 |
| loose-vulnerable-v086.json | 0 |
| mutillidae-sql-auth-v090.json | 0 |
| mutillidae-traversal-v094.json | 0 |
| php-upload-secure.json | 0 |
| php-upload.json | 0 |
| runtime-v0992.json | 0 |
| session-expiry.json | 0 |
| session-issue.json | 0 |
| session-report.json | 0 |
| session-reuse.json | 0 |
| session-rotation.json | 0 |
| traversal-positive-v0993.json | 0 |
| traversal-secure-v0993.json | 1 |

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
| PHP technology disclosure | potential | command-vulnerable-v0961.json, command-secure-v0961.json, traversal-positive-v0993.json, traversal-secure-v0993.json, runtime-v0992.json, loose-vulnerable-v086.json, loose-secure-v086.json, deser-vulnerable-v086.json, deser-secure-v086.json, php-upload.json, php-upload-secure.json, auth-session-v065.json, session-report.json, session-rotation.json, session-expiry.json, session-reuse.json, session-issue.json, absolute-timeout.json, idle-timeout.json, authorization-decision-report.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | command-vulnerable-v0961.json, command-secure-v0961.json, traversal-positive-v0993.json, traversal-secure-v0993.json, runtime-v0992.json, loose-vulnerable-v086.json, loose-secure-v086.json, deser-vulnerable-v086.json, deser-secure-v086.json, php-upload.json, php-upload-secure.json, auth-session-v065.json, session-report.json, session-rotation.json, session-expiry.json, session-reuse.json, session-issue.json, absolute-timeout.json, idle-timeout.json, authorization-decision-report.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |
| PHP technology disclosure via workflow | potential | mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/ | Workflow matched: detected | Not specified |
| Potential PHP info disclosure via workflow | potential | mutillidae-sql-auth-v090.json | http://192.168.189.133/mutillidae/phpinfo.php | Workflow matched: match | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| Controlled path traversal | observed | traversal-positive-v0993.json | http://127.0.0.1:8080/traversal-positive.php?file=readme.txt | controlled canary marker observed | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/phpinfo.php | phpinfo-style response disclosed Server API: built-in http server | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: Exact PHP patch version not observed; applicability cannot be established; source confidence=low; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: Exact PHP patch version not observed; applicability cannot be established; source confidence=low; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | runtime-v0992.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| SQL injection | skipped | runtime-v0992.json | http://127.0.0.1:8080/echo.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| SQL injection | skipped | runtime-v0992.json | http://127.0.0.1:8080/dynamic-parameters.php?search=1 | requires -active | Not specified |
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
| confirmed:1 | Controlled local file inclusion canary observed | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-98 | A05:2025 Injection | source_described_effect; Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:2 | Controlled PHP shell metacharacter interpretation in local lab | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-78 | A05:2025 Injection | source_described_effect; Fixed harmless shell separator marker (source-described); arbitrary execution not established; Not established beyond source evidence | Avoid shell execution on untrusted input; use direct APIs and strict server-side allowlists. |
| confirmed:3 | SQL injection | unrated | not_rated | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-89 | A05:2025 Injection | source_described_effect; bounded_boolean_query_influence_demonstrated; read-only conditional record-selection behavior demonstrated | Use parameterized queries for the id input, enforce input types, and apply least privilege to database access. |
| confirmed:4 | Reflected HTML injection | unrated | not_rated | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | Not specified | Not specified | source_described_effect; unescaped_html_markup_reflection_demonstrated; Not established beyond source evidence | Contextually encode untrusted output and use templating with automatic HTML escaping |
| confirmed:5 | Controlled local file inclusion canary observed | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-98 | A05:2025 Injection | source_described_effect; Controlled canary file inclusion (source-described); unrestricted access not established; Not established beyond source evidence | Use a fixed allowlist of page identifiers and resolve only approved files. |
| confirmed:6 | Command injection | unrated | not_rated | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-78 | A05:2025 Injection | source_described_effect; bounded_shell_separator_echo_demonstrated; Not established beyond source evidence | Avoid invoking shells with untrusted input; use direct system APIs and strict validation. |
| confirmed:7 | Reflected XSS | unrated | not_rated | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-79 | A05:2025 Injection | source_described_effect; bounded_browser_dom_mutation_demonstrated; Not established beyond source evidence | Use context-sensitive output encoding and a restrictive Content Security Policy. |
| confirmed:8 | Controlled PHP numeric-string loose comparison allows mismatched token | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | Not specified | Not specified | source_described_effect; Mismatched numeric-string token accepted by fixture (source-described); no real account bypass; Not established beyond source evidence | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| confirmed:9 | Controlled PHP object instantiation during deserialization | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-502 | A08:2025 Software or Data Integrity Failures | source_described_effect; Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated; Not established beyond source evidence | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:10 | Approved harmless upload is publicly retrievable | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | Not specified | Not specified | source_described_effect; Harmless text upload and retrieval (source-described); executable upload and arbitrary code execution not established; Not established beyond source evidence | Store uploads outside the public web root; restrict retrieval through authorization and enforce server-side file policies. |
| potential:11 | PHP technology disclosure | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:12 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| potential:13 | PHP technology disclosure via workflow | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Disable unnecessary expose_php headers in production |
| potential:14 | Potential PHP info disclosure via workflow | medium | provisional_medium | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Restrict access to PHP configuration pages |
| observation:15 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:16 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:17 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:18 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:19 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:20 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:21 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:22 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:23 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:24 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:42 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:43 | PHP loose comparison bypass | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:44 | PHP object deserialization | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:45 | Controlled path traversal | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| observation:46 | Secure upload fixture review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:47 | Approved isolated PHP form login and session observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | No remediation inferred from a session demonstration. |
| observation:48 | Application-defined marker continuity observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not applicable; diagnostic observation only. |
| observation:49 | Application-defined authentication marker observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not applicable; diagnostic observation only. |
| observation:50 | Session identifier rotation after lab login | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not applicable to local test fixture. |
| observation:51 | Server session invalidation observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not applicable to the local session fixture. |
| observation:52 | Session reuse denied after logout | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not applicable to local test fixture. |
| observation:53 | Server session cookie issuance observation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not applicable to the local session fixture. |
| observation:54 | Server-side absolute session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:55 | Server-side idle session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:56 | Explicit authorization policy decision for policy-insecure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:57 | Explicit authorization policy decision for policy-secure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| negative_control:58 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:59 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:60 | Controlled command injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-78 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:61 | Controlled path traversal | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-22 | A01:2025 Broken Access Control | not_established; not_established; Not established beyond source evidence | Use fixed file identifiers and enforce canonical path containment. |
| negative_control:62 | SQL injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:63 | Reflected XSS | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-79 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:64 | Controlled file inclusion | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-98 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:65 | Command injection | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-78 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| negative_control:66 | Reflected XSS | not_rated | not_rated | scoped_non_demonstration; Only the configured control outcome is established, not absence of vulnerability. | CWE-79 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
