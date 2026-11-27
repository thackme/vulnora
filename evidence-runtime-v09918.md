# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.18 | **Generated (UTC):** 2026-11-22T15:48:08Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 3 | Confirmed findings: 0 | Potential findings: 2 | Observations: 48 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 3 supplied completed reports: 0 source-confirmed findings, 2 potential findings, 48 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| runtime-local-v09917.json | Not specified | PHP runtime disclosure | observed | observation:3 |
| runtime-local-v09917.json | Not specified | PHP runtime review: Local CLI memory policy | observed | observation:4 |
| runtime-local-v09917.json | Not specified | PHP runtime review: Local bounded allocation diagnostic | observed | observation:5 |
| runtime-local-v09917.json | Not specified | PHP runtime review: Local CGI deployment review | not_assessed | observation:6 |
| runtime-local-v09917.json | Not specified | Assessment coverage | no_reported_findings | observation:7 |
| runtime-multipart-v09918.json | Not specified | PHP runtime disclosure | observed | observation:47 |
| runtime-multipart-v09918.json | Not specified | PHP runtime review: Benign multipart and request input lifecycle | observed | observation:48 |
| runtime-multipart-v09918.json | Not specified | PHP runtime review: Session upload progress policy | observed | observation:49 |
| runtime-multipart-v09918.json | Not specified | Assessment coverage | no_reported_findings | observation:50 |
| runtime-v09917.json | Not specified | PHP technology disclosure | potential | potential:1 |
| runtime-v09917.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| runtime-v09917.json | Not specified | PHP version reconciliation | observed | observation:8 |
| runtime-v09917.json | Not specified | PHP runtime disclosure | observed | observation:9 |
| runtime-v09917.json | Not specified | PHP configuration: memory_limit | observed | observation:10 |
| runtime-v09917.json | Not specified | PHP configuration: file_uploads | observed | observation:11 |
| runtime-v09917.json | Not specified | PHP configuration: post_max_size | observed | observation:12 |
| runtime-v09917.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:13 |
| runtime-v09917.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:14 |
| runtime-v09917.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:15 |
| runtime-v09917.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:16 |
| runtime-v09917.json | Not specified | PHP configuration: display_errors | observed | observation:17 |
| runtime-v09917.json | Not specified | PHP runtime review: Memory policy | observed | observation:18 |
| runtime-v09917.json | Not specified | PHP runtime review: Multipart and upload policy | observed | observation:19 |
| runtime-v09917.json | Not specified | PHP runtime review: Session upload policy | observed | observation:20 |
| runtime-v09917.json | Not specified | PHP runtime review: CGI configuration policy | not_assessed | observation:21 |
| runtime-v09917.json | Not specified | PHP advisory catalog freshness | observed | observation:22 |
| runtime-v09917.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:23 |
| runtime-v09917.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:24 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:25 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:26 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:27 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:28 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:29 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:30 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:31 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:32 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:33 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:34 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:35 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:36 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:37 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:38 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:39 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:40 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:41 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:42 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:43 |
| runtime-v09917.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:44 |
| runtime-v09917.json | Not specified | SQL injection | skipped, skipped | observation:45, observation:46 |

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
| runtime-v09917.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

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
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Local CLI reports PHP 8.5.12; Not evidence of remote web SAPI or web patch state. | not_established |
| PHP runtime review: Local CLI memory policy | observed | Not specified | local PHP CLI | CLI memory_limit: 128M | not_established |
| PHP runtime review: Local bounded allocation diagnostic | observed | Not specified | local PHP CLI | Ordinary 4096-byte allocation and release completed. | not_established |
| PHP runtime review: Local CGI deployment review | not_assessed | Not specified | local PHP CLI | CLI cannot establish CGI deployment or effective argument handling. | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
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
| PHP runtime disclosure | observed | Not specified | http://127.0.0.1:8080/runtime-multipart-review.php | Dedicated loopback PHP fixture | not_established |
| PHP runtime review: Benign multipart and request input lifecycle | observed | Not specified | http://127.0.0.1:8080/runtime-multipart-review.php | Baseline and follow-up clean=True; fixed multipart field matched=True | not_established |
| PHP runtime review: Session upload progress policy | observed | Not specified | http://127.0.0.1:8080/runtime-multipart-review.php | upload progress enabled=on; cleanup=on | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| potential:1 | PHP technology disclosure | info | provisional_informational | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:2 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| observation:3 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:4 | PHP runtime review: Local CLI memory policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review web worker resource limits and installed vendor updates. |
| observation:5 | PHP runtime review: Local bounded allocation diagnostic | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Use vendor-supported diagnostics in an isolated test environment. |
| observation:6 | PHP runtime review: Local CGI deployment review | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review actual web-server handler configuration and vendor patch evidence. |
| observation:7 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:8 | PHP version reconciliation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:9 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:10 | PHP configuration: memory_limit | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:11 | PHP configuration: file_uploads | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:12 | PHP configuration: post_max_size | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:13 | PHP configuration: upload_max_filesize | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:14 | PHP configuration: session.upload_progress.enabled | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:15 | PHP configuration: session.upload_progress.cleanup | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:16 | PHP configuration: cgi.force_redirect | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:17 | PHP configuration: display_errors | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:18 | PHP runtime review: Memory policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review resource limits and vendor security updates with the administrator. |
| observation:19 | PHP runtime review: Multipart and upload policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review upload size and content policies; validate using approved benign fixtures. |
| observation:20 | PHP runtime review: Session upload policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review session cleanup and isolation configuration with the administrator. |
| observation:21 | PHP runtime review: CGI configuration policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review deployment configuration and vendor security guidance. |
| observation:22 | PHP advisory catalog freshness | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor notices and refresh advisory metadata regularly. |
| observation:23 | PHP runtime advisory CVE-2026-109618 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:24 | PHP runtime advisory CVE-2026-109619 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:25 | PHP advisory CVE-2000-0967 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2006-3011 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2022-37454 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2025-1218 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2025-14177 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2025-14178 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2025-14180 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2025-14181 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2026-17543 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2026-17544 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | PHP advisory CVE-2026-17545 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:36 | PHP advisory CVE-2026-6103 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:37 | PHP advisory CVE-2026-7260 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:38 | PHP advisory CVE-2026-91765 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:39 | PHP advisory CVE-2026-91766 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:40 | PHP advisory CVE-2026-91767 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:41 | PHP advisory CVE-2026-91768 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:42 | PHP advisory CVE-2026-91769 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:43 | PHP advisory CVE-2026-92842 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:44 | PHP advisory CVE-2026-93682 | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:45 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:46 | SQL injection | not_rated | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established; Not established beyond source evidence | Not specified |
| observation:47 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:48 | PHP runtime review: Benign multipart and request input lifecycle | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review request handling and isolation in the real deployment. |
| observation:49 | PHP runtime review: Session upload progress policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review session progress lifecycle and vendor security guidance. |
| observation:50 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy named command fixture non-demonstrations are inferred from source naming and absence of a matching finding; legacy deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither establishes general security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
