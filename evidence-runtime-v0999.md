# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.8 | **Generated (UTC):** 2026-11-22T08:23:46Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 1 | Confirmed findings: 0 | Potential findings: 2 | Observations: 34 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 1 supplied completed reports: 0 source-confirmed findings, 2 potential findings, 34 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| runtime-v0999.json | Not specified | PHP technology disclosure | potential | potential:1 |
| runtime-v0999.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| runtime-v0999.json | Not specified | PHP version reconciliation | observed | observation:3 |
| runtime-v0999.json | Not specified | PHP runtime disclosure | observed | observation:4 |
| runtime-v0999.json | Not specified | PHP configuration: memory_limit | observed | observation:5 |
| runtime-v0999.json | Not specified | PHP configuration: file_uploads | observed | observation:6 |
| runtime-v0999.json | Not specified | PHP configuration: post_max_size | observed | observation:7 |
| runtime-v0999.json | Not specified | PHP configuration: upload_max_filesize | observed | observation:8 |
| runtime-v0999.json | Not specified | PHP configuration: session.upload_progress.enabled | observed | observation:9 |
| runtime-v0999.json | Not specified | PHP configuration: session.upload_progress.cleanup | observed | observation:10 |
| runtime-v0999.json | Not specified | PHP configuration: cgi.force_redirect | not_assessed | observation:11 |
| runtime-v0999.json | Not specified | PHP configuration: display_errors | observed | observation:12 |
| runtime-v0999.json | Not specified | PHP runtime advisory CVE-2026-109618 | advisory_review | observation:13 |
| runtime-v0999.json | Not specified | PHP runtime advisory CVE-2026-109619 | advisory_review | observation:14 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2000-0967 | advisory_review | observation:15 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2006-3011 | advisory_review | observation:16 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2022-37454 | advisory_review | observation:17 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2025-1218 | advisory_review | observation:18 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2025-14177 | advisory_review | observation:19 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2025-14178 | advisory_review | observation:20 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2025-14180 | advisory_review | observation:21 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2025-14181 | advisory_review | observation:22 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-17543 | advisory_review | observation:23 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-17544 | advisory_review | observation:24 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-17545 | advisory_review | observation:25 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-6103 | advisory_review | observation:26 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-7260 | advisory_review | observation:27 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-91765 | advisory_review | observation:28 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-91766 | advisory_review | observation:29 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-91767 | advisory_review | observation:30 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-91768 | advisory_review | observation:31 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-91769 | advisory_review | observation:32 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-92842 | advisory_review | observation:33 |
| runtime-v0999.json | Not specified | PHP advisory CVE-2026-93682 | advisory_review | observation:34 |
| runtime-v0999.json | Not specified | SQL injection | skipped, skipped | observation:35, observation:36 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:2 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:1 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| runtime-v0999.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | runtime-v0999.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP"; additional evidence: Workflow matched: detected | Not specified |
| Potentially exposed phpinfo page | potential | runtime-v0999.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version"; additional evidence: Workflow matched: match | Not specified |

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
| PHP runtime advisory CVE-2026-109618 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed | not_established |
| PHP runtime advisory CVE-2026-109619 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | upstream_fixed_range / not_demonstrated: Observed version is at or above upstream fix 8.5.12; deployment integrity and other weaknesses are not assessed | not_established |
| PHP advisory CVE-2000-0967 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2006-3011 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2022-37454 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2025-1218 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2025-14177 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2025-14178 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2025-14180 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2025-14181 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-17543 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-17544 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-17545 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-6103 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-7260 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-91765 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-91766 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-91767 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-91768 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-91769 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-92842 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| PHP advisory CVE-2026-93682 | advisory_review | runtime-v0999.json | http://127.0.0.1:8080/ | unknown / not_assessed: NVD discovery only; affected versions and runtime conditions require review | not_established |
| SQL injection | skipped | runtime-v0999.json | http://127.0.0.1:8080/echo.php | POST form requires a separately approved generic SQL POST workflow | Not specified |
| SQL injection | skipped | runtime-v0999.json | http://127.0.0.1:8080/dynamic-parameters.php?search=1 | requires -active | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Confidence | CWE | OWASP | Exploitability | Remediation |
|---|---|---|---|---|---|---|---|
| potential:1 | PHP technology disclosure | info | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:2 | Potentially exposed phpinfo page | medium | heuristic_review_required | Not specified | A02:2025 Security Misconfiguration | not_established | Remove or restrict publicly accessible phpinfo pages. |
| observation:3 | PHP version reconciliation | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:4 | PHP runtime disclosure | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:5 | PHP configuration: memory_limit | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:6 | PHP configuration: file_uploads | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:7 | PHP configuration: post_max_size | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:8 | PHP configuration: upload_max_filesize | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:9 | PHP configuration: session.upload_progress.enabled | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:10 | PHP configuration: session.upload_progress.cleanup | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:11 | PHP configuration: cgi.force_redirect | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:12 | PHP configuration: display_errors | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Not specified |
| observation:13 | PHP runtime advisory CVE-2026-109618 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:14 | PHP runtime advisory CVE-2026-109619 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Upgrade to a fixed PHP release or apply a verified vendor security backport; assess runtime exposure and deployment-specific mitigations. |
| observation:15 | PHP advisory CVE-2000-0967 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:16 | PHP advisory CVE-2006-3011 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:17 | PHP advisory CVE-2022-37454 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:18 | PHP advisory CVE-2025-1218 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:19 | PHP advisory CVE-2025-14177 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:20 | PHP advisory CVE-2025-14178 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:21 | PHP advisory CVE-2025-14180 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:22 | PHP advisory CVE-2025-14181 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:23 | PHP advisory CVE-2026-17543 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:24 | PHP advisory CVE-2026-17544 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:25 | PHP advisory CVE-2026-17545 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:26 | PHP advisory CVE-2026-6103 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:27 | PHP advisory CVE-2026-7260 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:28 | PHP advisory CVE-2026-91765 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:29 | PHP advisory CVE-2026-91766 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:30 | PHP advisory CVE-2026-91767 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:31 | PHP advisory CVE-2026-91768 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:32 | PHP advisory CVE-2026-91769 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:33 | PHP advisory CVE-2026-92842 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:34 | PHP advisory CVE-2026-93682 | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established | Review vendor advisory and affected releases; apply verified applicable fixes. |
| observation:35 | SQL injection | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established | Not specified |
| observation:36 | SQL injection | not_rated | inconclusive_or_observed | CWE-89 | A05:2025 Injection | not_established | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Secure-fixture negative results are classified as scoped non-demonstrations from explicit secure-fixture naming and absence of the matching vulnerability finding; they do not prove absence of other vulnerabilities.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
