# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.31 | **Generated (UTC):** 2026-11-22T18:23:20Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 6 | Confirmed findings: 0 | Potential findings: 2 | Observations: 72 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 6 supplied completed reports: 0 source-confirmed findings, 2 potential findings, 72 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| runtime-local-v09917.json | Not specified | PHP runtime disclosure | observed | observation:42 |
| runtime-local-v09917.json | Not specified | PHP runtime review: Local CLI memory policy | observed | observation:43 |
| runtime-local-v09917.json | Not specified | PHP runtime review: Local bounded allocation diagnostic | observed | observation:44 |
| runtime-local-v09917.json | Not specified | PHP runtime review: Local CGI deployment review | not_assessed | observation:45 |
| runtime-local-v09917.json | Not specified | Assessment coverage | no_reported_findings | observation:46 |
| runtime-multipart-v09918.json | Not specified | PHP runtime disclosure | observed | observation:47 |
| runtime-multipart-v09918.json | Not specified | PHP runtime review: Benign multipart and request input lifecycle | observed | observation:48 |
| runtime-multipart-v09918.json | Not specified | PHP runtime review: Session upload progress policy | observed | observation:49 |
| runtime-multipart-v09918.json | Not specified | Assessment coverage | no_reported_findings | observation:50 |
| runtime-path-v09920.json | Not specified | PHP runtime disclosure | observed | observation:57 |
| runtime-path-v09920.json | Not specified | PHP runtime review: Path traversal: canonical directory boundary | observed | observation:58 |
| runtime-path-v09920.json | Not specified | PHP runtime review: File inclusion: fixed identifier allowlist | observed | observation:59 |
| runtime-path-v09920.json | Not specified | PHP runtime review: Synthetic path fixture cleanup | observed | observation:60 |
| runtime-path-v09920.json | Not specified | Assessment coverage | no_reported_findings | observation:61 |
| runtime-storage-v09931.json | Not specified | PHP runtime disclosure | observed | observation:62 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Upload storage isolation fixture | observed | observation:63 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Canonical path boundary fixture | observed | observation:64 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Storage fixture cleanup | observed | observation:65 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: memory_limit | observed | observation:66 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: max_execution_time | observed | observation:67 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: post_max_size | observed | observation:68 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: upload_max_filesize | observed | observation:69 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: session.upload_progress.enabled | observed | observation:70 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: session.upload_progress.cleanup | observed | observation:71 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: cgi.force_redirect | not_assessed | observation:72 |
| runtime-storage-v09931.json | Not specified | PHP runtime review: Local CLI policy: cgi.fix_pathinfo | not_assessed | observation:73 |
| runtime-storage-v09931.json | Not specified | Assessment coverage | no_reported_findings | observation:74 |
| runtime-upload-v09919-retest.json | Not specified | PHP runtime disclosure | observed | observation:51 |
| runtime-upload-v09919-retest.json | Not specified | PHP runtime review: Benign file receipt | observed | observation:52 |
| runtime-upload-v09919-retest.json | Not specified | PHP runtime review: Strict filename and MIME policy controls | observed | observation:53 |
| runtime-upload-v09919-retest.json | Not specified | PHP runtime review: Content-only policy comparison | observed | observation:54 |
| runtime-upload-v09919-retest.json | Not specified | PHP runtime review: Explicit temporary-file cleanup | observed | observation:55 |
| runtime-upload-v09919-retest.json | Not specified | Assessment coverage | no_reported_findings | observation:56 |
| runtime-v09917.json | Not specified | PHP technology disclosure | potential | potential:1 |
| runtime-v09917.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| runtime-v09917.json | Not specified | PHP version reconciliation | observed | observation:3 |
| runtime-v09917.json | Not specified | PHP runtime disclosure | observed | observation:4 |
| runtime-v09917.json | Not specified | PHP configuration: memory_limit | observed | observation:5 |
| runtime-v09917.json | Not specified | PHP configuration: file_uploads | observed | observation:6 |
| runtime-v09917.json | Not specified | PHP configuration: post_max_size | observed | observation:7 |
| runtime-v09917.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:8 |
| runtime-v09917.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:9 |
| runtime-v09917.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:10 |
| runtime-v09917.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:11 |
| runtime-v09917.json | Not specified | PHP configuration: display_errors | observed | observation:12 |
| runtime-v09917.json | Not specified | PHP runtime review: Memory policy | observed | observation:13 |
| runtime-v09917.json | Not specified | PHP runtime review: Multipart and upload policy | observed | observation:14 |
| runtime-v09917.json | Not specified | PHP runtime review: Session upload policy | observed | observation:15 |
| runtime-v09917.json | Not specified | PHP runtime review: CGI configuration policy | not_assessed | observation:16 |
| runtime-v09917.json | Not specified | PHP advisory catalog freshness | observed | observation:17 |
| runtime-v09917.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:18 |
| runtime-v09917.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:19 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:20 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:21 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:22 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:23 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:24 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:25 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:26 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:27 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:28 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:29 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:30 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:31 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:32 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:33 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:34 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:35 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:36 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:37 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:38 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:39 |
| runtime-v09917.json | Not specified | SQL injection | skipped, skipped | observation:40, observation:41 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:2 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:1 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| runtime-local-v09917.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| runtime-multipart-v09918.json | http://127.0.0.1:8080/runtime-multipart-review.php | Not specified | local_multipart_fixture | Not specified |
| runtime-path-v09920.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| runtime-storage-v09931.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| runtime-upload-v09919-retest.json | http://127.0.0.1:8080/runtime-upload-review.php | Not specified | local_upload_policy_fixture | Not specified |
| runtime-v09917.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| runtime-local-v09917.json | dcd7b45bf6eab24f0b46538287c0f7cf8429c595390b03ee938cac97dbd3ae88 |
| runtime-multipart-v09918.json | 1a33b3e613e935df516939c457110ef2a9f2d0d53507a89bf0b540b054382eec |
| runtime-path-v09920.json | 2764f1fd4c32e77b7d487793b8cc5c3e65fb60146523b8580e1cbd398730591d |
| runtime-storage-v09931.json | 8c041e51e7ccad0bce23cc194a3093c8898c4e1e111a0358d8869bb277e97fd8 |
| runtime-upload-v09919-retest.json | 5df8c7d6644f9e8af5ad6ab058f0fb8227bf25f47faabacd6ac09917388e36a0 |
| runtime-v09917.json | a7ac263ede80e5691295d8bb6fad7b4d3179da20ac4940d5f9fabfdc177a0189 |

| Source | Negative control rows |
|---|---|
| runtime-local-v09917.json | 0 |
| runtime-multipart-v09918.json | 0 |
| runtime-path-v09920.json | 0 |
| runtime-storage-v09931.json | 0 |
| runtime-upload-v09919-retest.json | 0 |
| runtime-v09917.json | 0 |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | runtime-v09917.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP"; additional evidence: Workflow matched: detected | Not specified |
| Potentially exposed phpinfo page | potential | runtime-v09917.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version"; additional evidence: Workflow matched: match | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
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
| PHP advisory catalog freshness | observed | Not specified | http://127.0.0.1:8080/ | Source snapshot: curated=2; discovered=20; freshness=recent; last successful refresh=2026-11-22T14:44:31Z; evaluated=2026-11-22T15:40:36Z | not_established |
| PHP runtime advisory CVE-2026-109618 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-w8hw-w9fx-j79w; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed; source confidence=medium; source references: https://github.com/advisories/GHSA-6wmf-4rv5-p3rp; https://www.php.net/archive/2026.php; https://www.cyber.gc.ca/en/alerts-advisories/al26-026-critical-vulnerabilities-impacting-php-cve-2026-109618-cve-2026-109619 | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2000-0967 | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2006-3011 | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2022-37454 | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-1218 | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14177 | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14178 | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14180 | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2025-14181 | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17543 | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17544 | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-17545 | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-6103 | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-7260 | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91765 | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91766 | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91767 | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91768 | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-91769 | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-92842 | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | runtime-v09917.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review; source confidence=low; source references: https://nvd.nist.gov/vuln/detail/CVE-2026-93682 | not_established |
| SQL injection | skipped | runtime-v09917.json | http://127.0.0.1:8080/echo.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| SQL injection | skipped | runtime-v09917.json | http://127.0.0.1:8080/dynamic-parameters.php?search=1 | requires -active | Not specified |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Local CLI reports PHP 8.5.12; Not evidence of remote web SAPI or web patch state. | not_established |
| PHP runtime review: Local CLI memory policy | observed | Not specified | local PHP CLI | CLI memory_limit: 128M | not_established |
| PHP runtime review: Local bounded allocation diagnostic | observed | Not specified | local PHP CLI | Ordinary 4096-byte allocation and release completed. | not_established |
| PHP runtime review: Local CGI deployment review | not_assessed | Not specified | local PHP CLI | CLI cannot establish CGI deployment or effective argument handling. | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/runtime-multipart-review.php | Dedicated loopback PHP fixture | not_established |
| PHP runtime review: Benign multipart and request input lifecycle | observed | Not specified | http://127.0.0.1:8080/runtime-multipart-review.php | Baseline and follow-up clean=True; fixed multipart field matched=True | not_established |
| PHP runtime review: Session upload progress policy | observed | Not specified | http://127.0.0.1:8080/runtime-multipart-review.php | upload progress enabled=on; cleanup=on | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/runtime-upload-review.php | Three fixed benign multipart file controls | not_established |
| PHP runtime review: Benign file receipt | observed | Not specified | http://127.0.0.1:8080/runtime-upload-review.php | Three fixed text uploads matched digest=True | not_established |
| PHP runtime review: Strict filename and MIME policy controls | observed | Not specified | http://127.0.0.1:8080/runtime-upload-review.php | Correct sample accepted and two disallowed metadata controls rejected=True | not_established |
| PHP runtime review: Content-only policy comparison | observed | Not specified | http://127.0.0.1:8080/runtime-upload-review.php | All three harmless samples accepted by content-only policy=True | not_established |
| PHP runtime review: Explicit temporary-file cleanup | observed | Not specified | http://127.0.0.1:8080/runtime-upload-review.php | All three PHP upload temporary files removed=True | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Synthetic directory and identifier policy diagnostic | not_established |
| PHP runtime review: Path traversal: canonical directory boundary | observed | Not specified | local PHP CLI | Inside path accepted=true; sibling path rejected=true | not_established |
| PHP runtime review: File inclusion: fixed identifier allowlist | observed | Not specified | local PHP CLI | Known identifier accepted=true; unknown identifier rejected=true | not_established |
| PHP runtime review: Synthetic path fixture cleanup | observed | Not specified | local PHP CLI | Temporary fixture root removed=true | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Synthetic storage isolation and runtime policy inventory | not_established |
| PHP runtime review: Upload storage isolation fixture | observed | Not specified | local PHP CLI | Generated inert text digest and separate synthetic public-directory boundary matched=true | not_established |
| PHP runtime review: Canonical path boundary fixture | observed | Not specified | local PHP CLI | Inside file accepted; sibling and unresolved path rejected=true | not_established |
| PHP runtime review: Storage fixture cleanup | observed | Not specified | local PHP CLI | Temporary root removed=true | not_established |
| PHP runtime review: Local CLI policy: memory_limit | observed | Not specified | local PHP CLI | 128M | not_established |
| PHP runtime review: Local CLI policy: max_execution_time | observed | Not specified | local PHP CLI | 0 | not_established |
| PHP runtime review: Local CLI policy: post_max_size | observed | Not specified | local PHP CLI | 8M | not_established |
| PHP runtime review: Local CLI policy: upload_max_filesize | observed | Not specified | local PHP CLI | 2M | not_established |
| PHP runtime review: Local CLI policy: session.upload_progress.enabled | observed | Not specified | local PHP CLI | 1 | not_established |
| PHP runtime review: Local CLI policy: session.upload_progress.cleanup | observed | Not specified | local PHP CLI | 1 | not_established |
| PHP runtime review: Local CLI policy: cgi.force_redirect | not_assessed | Not specified | local PHP CLI | Unavailable or nonstandard value | not_established |
| PHP runtime review: Local CLI policy: cgi.fix_pathinfo | not_assessed | Not specified | local PHP CLI | Unavailable or nonstandard value | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| potential:1 | PHP technology disclosure | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:2 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| observation:3 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:4 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:5 | PHP configuration: memory_limit | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:6 | PHP configuration: file_uploads | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:7 | PHP configuration: post_max_size | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:8 | PHP configuration: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:9 | PHP configuration: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:10 | PHP configuration: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:11 | PHP configuration: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:12 | PHP configuration: display_errors | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:13 | PHP runtime review: Memory policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review resource limits and vendor security updates with the administrator. |
| observation:14 | PHP runtime review: Multipart and upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review upload size and content policies; validate using approved benign fixtures. |
| observation:15 | PHP runtime review: Session upload policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review session cleanup and isolation configuration with the administrator. |
| observation:16 | PHP runtime review: CGI configuration policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review deployment configuration and vendor security guidance. |
| observation:17 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:18 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:19 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:20 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:21 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:22 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:23 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:24 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:41 | SQL injection | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | CWE-89 | A05:2025 Injection | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:42 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:43 | PHP runtime review: Local CLI memory policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review web worker resource limits and installed vendor updates. |
| observation:44 | PHP runtime review: Local bounded allocation diagnostic | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Use vendor-supported diagnostics in an isolated test environment. |
| observation:45 | PHP runtime review: Local CGI deployment review | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review actual web-server handler configuration and vendor patch evidence. |
| observation:46 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:47 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:48 | PHP runtime review: Benign multipart and request input lifecycle | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review request handling and isolation in the real deployment. |
| observation:49 | PHP runtime review: Session upload progress policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review session progress lifecycle and vendor security guidance. |
| observation:50 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:51 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:52 | PHP runtime review: Benign file receipt | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Validate upload size and content policy. |
| observation:53 | PHP runtime review: Strict filename and MIME policy controls | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Use server-side content checks and generated filenames. |
| observation:54 | PHP runtime review: Content-only policy comparison | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review whether filename and declared MIME restrictions are required. |
| observation:55 | PHP runtime review: Explicit temporary-file cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Keep uploaded files outside public roots and remove transient files. |
| observation:56 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:57 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:58 | PHP runtime review: Path traversal: canonical directory boundary | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Resolve canonical paths and enforce a directory separator boundary before opening files. |
| observation:59 | PHP runtime review: File inclusion: fixed identifier allowlist | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Map approved identifiers to fixed server-side files. |
| observation:60 | PHP runtime review: Synthetic path fixture cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Keep diagnostic artifacts separate from production data. |
| observation:61 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:62 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:63 | PHP runtime review: Upload storage isolation fixture | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Store uploads outside served directories and disable script execution in upload locations. |
| observation:64 | PHP runtime review: Canonical path boundary fixture | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Resolve canonical paths and reject paths outside the approved directory. |
| observation:65 | PHP runtime review: Storage fixture cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Remove temporary diagnostic material. |
| observation:66 | PHP runtime review: Local CLI policy: memory_limit | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:67 | PHP runtime review: Local CLI policy: max_execution_time | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:68 | PHP runtime review: Local CLI policy: post_max_size | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:69 | PHP runtime review: Local CLI policy: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:70 | PHP runtime review: Local CLI policy: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:71 | PHP runtime review: Local CLI policy: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:72 | PHP runtime review: Local CLI policy: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:73 | PHP runtime review: Local CLI policy: cgi.fix_pathinfo | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Compare with effective web SAPI settings and vendor guidance. |
| observation:74 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
