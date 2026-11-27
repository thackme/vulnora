# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.22 | **Generated (UTC):** 2026-11-22T16:23:03Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 10 | Confirmed findings: 0 | Potential findings: 2 | Observations: 19 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 10 supplied completed reports: 0 source-confirmed findings, 2 potential findings, 19 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| absolute-timeout.json | Not specified | PHP technology disclosure | potential | potential:1 |
| absolute-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| absolute-timeout.json | Not specified | Server-side absolute session timeout policy assessment | observed | observation:10 |
| auth-session-v065.json | Not specified | PHP technology disclosure | potential | potential:1 |
| auth-session-v065.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| auth-session-v065.json | Not specified | Approved isolated PHP form login and session observation | observed | observation:3 |
| authorization-decision-report.json | Not specified | PHP technology disclosure | potential | potential:1 |
| authorization-decision-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-insecure | observed | observation:12 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-secure | observed | observation:13 |
| idle-timeout.json | Not specified | PHP technology disclosure | potential | potential:1 |
| idle-timeout.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| idle-timeout.json | Not specified | Server-side idle session timeout policy assessment | observed | observation:11 |
| runtime-session-v09922.json | Not specified | PHP runtime disclosure | observed | observation:14 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session cookie configuration | observed | observation:15 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session rotation control | observed | observation:16 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session destruction control | observed | observation:17 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session fixture cleanup | observed | observation:18 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Administrative authorization: fixed role policy | observed | observation:19 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session timeout: fixed boundary policy | observed | observation:20 |
| runtime-session-v09922.json | Not specified | Assessment coverage | no_reported_findings | observation:21 |
| session-expiry.json | Not specified | PHP technology disclosure | potential | potential:1 |
| session-expiry.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| session-expiry.json | Not specified | Server session invalidation observation | observed | observation:7 |
| session-issue.json | Not specified | PHP technology disclosure | potential | potential:1 |
| session-issue.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| session-issue.json | Not specified | Server session cookie issuance observation | observed | observation:9 |
| session-report.json | Not specified | PHP technology disclosure | potential | potential:1 |
| session-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| session-report.json | Not specified | Application-defined marker continuity observation | observed | observation:4 |
| session-report.json | Not specified | Application-defined authentication marker observation | observed | observation:5 |
| session-reuse.json | Not specified | PHP technology disclosure | potential | potential:1 |
| session-reuse.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| session-reuse.json | Not specified | Session reuse denied after logout | observed | observation:8 |
| session-rotation.json | Not specified | PHP technology disclosure | potential | potential:1 |
| session-rotation.json | Not specified | Potentially exposed phpinfo page | potential | potential:2 |
| session-rotation.json | Not specified | Session identifier rotation after lab login | observed | observation:6 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| potential:2 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:1 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| absolute-timeout.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| auth-session-v065.json | http://127.0.0.1:8080/ | Not specified | Not specified | isolated_workflow_session_verified |
| authorization-decision-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| idle-timeout.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| runtime-session-v09922.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| session-expiry.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| session-issue.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| session-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | cookie-supplied-unverified |
| session-reuse.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| session-rotation.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |

## Confirmed findings (source-classified)

No entries in the supplied reports.

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | auth-session-v065.json, session-report.json, session-rotation.json, session-expiry.json, session-reuse.json, session-issue.json, absolute-timeout.json, idle-timeout.json, authorization-decision-report.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | auth-session-v065.json, session-report.json, session-rotation.json, session-expiry.json, session-reuse.json, session-issue.json, absolute-timeout.json, idle-timeout.json, authorization-decision-report.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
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
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Isolated synthetic session and authorization policy diagnostic | not_established |
| PHP runtime review: Session cookie configuration | observed | Not specified | local PHP CLI | CLI Secure=false; HttpOnly=false; SameSite=unset | not_established |
| PHP runtime review: Session rotation control | observed | Not specified | local PHP CLI | Identifier changed and old fixture storage removed=true | not_established |
| PHP runtime review: Session destruction control | observed | Not specified | local PHP CLI | New fixture storage removed=true | not_established |
| PHP runtime review: Session fixture cleanup | observed | Not specified | local PHP CLI | Isolated fixture directory removed=true | not_established |
| PHP runtime review: Administrative authorization: fixed role policy | observed | Not specified | local PHP CLI | Administrator allowed; member and anonymous denied=true | not_established |
| PHP runtime review: Session timeout: fixed boundary policy | observed | Not specified | local PHP CLI | Fresh accepted; idle and absolute boundary denied=true | not_established |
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
| observation:3 | Approved isolated PHP form login and session observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | No remediation inferred from a session demonstration. |
| observation:4 | Application-defined marker continuity observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable; diagnostic observation only. |
| observation:5 | Application-defined authentication marker observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable; diagnostic observation only. |
| observation:6 | Session identifier rotation after lab login | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to local test fixture. |
| observation:7 | Server session invalidation observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to the local session fixture. |
| observation:8 | Session reuse denied after logout | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to local test fixture. |
| observation:9 | Server session cookie issuance observation | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not applicable to the local session fixture. |
| observation:10 | Server-side absolute session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:11 | Server-side idle session timeout policy assessment | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Apply documented server-side session policy where needed. |
| observation:12 | Explicit authorization policy decision for policy-insecure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:13 | Explicit authorization policy decision for policy-secure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:14 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |
| observation:15 | PHP runtime review: Session cookie configuration | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Review actual HTTPS responses and enforce appropriate cookie attributes. |
| observation:16 | PHP runtime review: Session rotation control | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Regenerate session identifiers after authentication and privilege changes. |
| observation:17 | PHP runtime review: Session destruction control | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Invalidate server-side sessions at logout. |
| observation:18 | PHP runtime review: Session fixture cleanup | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Isolate diagnostic session storage. |
| observation:19 | PHP runtime review: Administrative authorization: fixed role policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Enforce authorization server-side for each administrative action. |
| observation:20 | PHP runtime review: Session timeout: fixed boundary policy | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Enforce idle and absolute expiration server-side. |
| observation:21 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed | Not specified | Not specified | not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy named command fixture non-demonstrations are inferred from source naming and absence of a matching finding; legacy deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither establishes general security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
