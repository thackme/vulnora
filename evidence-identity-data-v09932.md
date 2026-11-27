# Vulnora: Unified PHP Assessment Evidence Summary

**Generator:** Vulnora v0.99.32 | **Generated (UTC):** 2026-11-22T18:35:22Z

**Mode:** Offline aggregation of existing assessment reports. **No new scans or exploitation performed.**

Source reports: 8 | Confirmed findings: 2 | Potential findings: 2 | Observations: 24 | Negative controls: 0 | Manual evidence: 0

## Executive summary

Offline review of 8 supplied completed reports: 2 source-confirmed findings, 2 potential findings, 24 observations, 0 scoped negative controls and 0 operator-attested evidence entries. Results are limited to the supplied assessments; no new requests or tests were performed.

## Vulnerability coverage by source

Only recorded evidence is represented; missing categories are not assessed by this summary.

| Source | Security level | Category | Outcomes | References |
|---|---|---|---|---|
| authorization-decision-report.json | Not specified | PHP technology disclosure | potential | potential:3 |
| authorization-decision-report.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-insecure | observed | observation:20 |
| authorization-decision-report.json | Not specified | Explicit authorization policy decision for policy-secure | observed | observation:21 |
| deser-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| deser-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| deser-secure-v086.json | Not specified | PHP object deserialization | inconclusive | observation:5 |
| deser-vulnerable-v086.json | Not specified | Controlled PHP object instantiation during deserialization | confirmed | confirmed:1 |
| deser-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| deser-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| loose-secure-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| loose-secure-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| loose-secure-v086.json | Not specified | PHP loose comparison bypass | inconclusive | observation:6 |
| loose-vulnerable-v086.json | Not specified | Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | confirmed:2 |
| loose-vulnerable-v086.json | Not specified | PHP technology disclosure | potential | potential:3 |
| loose-vulnerable-v086.json | Not specified | Potentially exposed phpinfo page | potential | potential:4 |
| runtime-data-v09921.json | Not specified | PHP runtime disclosure | observed | observation:7 |
| runtime-data-v09921.json | Not specified | PHP runtime review: Loose comparison: fixed type controls | observed | observation:8 |
| runtime-data-v09921.json | Not specified | PHP runtime review: Deserialization: fixed data roundtrip | observed | observation:9 |
| runtime-data-v09921.json | Not specified | PHP runtime review: Deserialization: object class restriction | observed | observation:10 |
| runtime-data-v09921.json | Not specified | Assessment coverage | no_reported_findings | observation:11 |
| runtime-identity-data-v09932.json | Not specified | PHP runtime disclosure | observed | observation:22 |
| runtime-identity-data-v09932.json | Not specified | PHP runtime review: Data schema: typed positive and negative controls | observed | observation:23 |
| runtime-identity-data-v09932.json | Not specified | PHP runtime review: Strict comparison: scalar type boundaries | observed | observation:24 |
| runtime-identity-data-v09932.json | Not specified | PHP runtime review: Authorization: resource ownership and typed identity | observed | observation:25 |
| runtime-identity-data-v09932.json | Not specified | PHP runtime review: Authorization: role and authentication boundary | observed | observation:26 |
| runtime-identity-data-v09932.json | Not specified | PHP runtime review: Session policy: revoked context and unknown action | observed | observation:27 |
| runtime-identity-data-v09932.json | Not specified | Assessment coverage | no_reported_findings | observation:28 |
| runtime-session-v09922.json | Not specified | PHP runtime disclosure | observed | observation:12 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session cookie configuration | observed | observation:13 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session rotation control | observed | observation:14 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session destruction control | observed | observation:15 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session fixture cleanup | observed | observation:16 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Administrative authorization: fixed role policy | observed | observation:17 |
| runtime-session-v09922.json | Not specified | PHP runtime review: Session timeout: fixed boundary policy | observed | observation:18 |
| runtime-session-v09922.json | Not specified | Assessment coverage | no_reported_findings | observation:19 |

## Remediation priorities

Confirmed findings first, then validate potential findings; source severity orders each group.

| Reference | Priority | Category | Severity | Action |
|---|---|---|---|---|
| confirmed:1 | 1 — Address confirmed finding | Controlled PHP object instantiation during deserialization | medium | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:2 | 1 — Address confirmed finding | Controlled PHP numeric-string loose comparison allows mismatched token | medium | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| potential:4 | 2 — Validate potential finding | Potentially exposed phpinfo page | medium | Remove or restrict publicly accessible phpinfo pages. |
| potential:3 | 2 — Validate potential finding | PHP technology disclosure | info | Consider disabling expose_php and avoid unnecessary technology disclosure. |

## Assessment sources

| Report | Target | Security | Assessment | Authentication |
|---|---|---|---|---|
| authorization-decision-report.json | http://127.0.0.1:8080/ | Not specified | Not specified | named-contexts-supplied-unverified |
| deser-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| deser-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-secure-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| loose-vulnerable-v086.json | http://127.0.0.1:8080/ | Not specified | Not specified | not-configured |
| runtime-data-v09921.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| runtime-identity-data-v09932.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |
| runtime-session-v09922.json | local PHP CLI (operator-owned) | Not specified | local_runtime_diagnostic | Not specified |

## Evidence integrity review

Confirmed rows needing severity review: 0. SHA-256 identifies the source bytes consumed, not their authenticity. Missing severity requires operator review. Negative counts describe supplied evidence only.

| Source | SHA-256 |
|---|---|
| authorization-decision-report.json | 230d76c4577e79e7b02c4b2c9381ddf926f326853bb8b220e1985637b3f54c50 |
| deser-secure-v086.json | b9010cbcb405da2aa3ca7dc4d0ae785a23a6b3fe12b94bf404d38118ffdb1c9d |
| deser-vulnerable-v086.json | d78afeb1021bf13b5307907c5fe6dc0355bb38cc4c77647e604225594de00f70 |
| loose-secure-v086.json | 6482cca7f10d161c9c5d59c7fe246f9fd710487f044289011bb7b0cfddecb284 |
| loose-vulnerable-v086.json | a586ca53d930f59a14fa484ee21613cb7ae357ecad895f20e7668a287eabc444 |
| runtime-data-v09921.json | 9ecedbe00211a53e1fe32b9cca3192e62b80dd25c8c6f67fcf4a9389313d6555 |
| runtime-identity-data-v09932.json | 709abaee166b260976be42a686e7d62f2e123f714843aa7e96bbfac460e4def5 |
| runtime-session-v09922.json | 1283ec73221e1e9a73dd0a4a6377055c258b185fd33c214a5d99dd6b9c62f210 |

| Source | Negative control rows |
|---|---|
| authorization-decision-report.json | 0 |
| deser-secure-v086.json | 0 |
| deser-vulnerable-v086.json | 0 |
| loose-secure-v086.json | 0 |
| loose-vulnerable-v086.json | 0 |
| runtime-data-v09921.json | 0 |
| runtime-identity-data-v09932.json | 0 |
| runtime-session-v09922.json | 0 |

## Confirmed findings (source-classified)

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| Controlled PHP object instantiation during deserialization | confirmed | deser-vulnerable-v086.json | http://127.0.0.1:8080/deser-vulnerable.php?data=%5BREDACTED%5D | Workflow matched: verified | Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated |
| Controlled PHP numeric-string loose comparison allows mismatched token | confirmed | loose-vulnerable-v086.json | http://127.0.0.1:8080/type-juggle-vulnerable.php?token=%5BREDACTED%5D | Workflow matched: verified | Mismatched numeric-string token accepted by fixture (source-described); no real account bypass |

## Potential findings

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP technology disclosure | potential | deser-vulnerable-v086.json, deser-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json, authorization-decision-report.json | http://127.0.0.1:8080/ | response header X-Powered-By contains "PHP" | Not specified |
| Potentially exposed phpinfo page | potential | deser-vulnerable-v086.json, deser-secure-v086.json, loose-vulnerable-v086.json, loose-secure-v086.json, authorization-decision-report.json | http://127.0.0.1:8080/phpinfo.php | response body contains "PHP Version" | Not specified |

## Observations and unconfirmed results

| Category | Classification | Source | Endpoint | Evidence or reason | Exploitability |
|---|---|---|---|---|---|
| PHP object deserialization | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| PHP loose comparison bypass | inconclusive | Not specified | http://127.0.0.1:8080/ | Legacy fixture report lacks an explicit category-specific control outcome. | not_established |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Fixed synthetic PHP data policy diagnostic | not_established |
| PHP runtime review: Loose comparison: fixed type controls | observed | Not specified | local PHP CLI | Same-type strict equality=true; different-type strict rejection=true; loose equality=true | not_established |
| PHP runtime review: Deserialization: fixed data roundtrip | observed | Not specified | local PHP CLI | Fixed array roundtrip=true | not_established |
| PHP runtime review: Deserialization: object class restriction | observed | Not specified | local PHP CLI | Fixed object reconstructed only as incomplete class=true | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Isolated synthetic session and authorization policy diagnostic | not_established |
| PHP runtime review: Session cookie configuration | observed | Not specified | local PHP CLI | CLI Secure=false; HttpOnly=false; SameSite=unset | not_established |
| PHP runtime review: Session rotation control | observed | Not specified | local PHP CLI | Identifier changed and old fixture storage removed=true | not_established |
| PHP runtime review: Session destruction control | observed | Not specified | local PHP CLI | New fixture storage removed=true | not_established |
| PHP runtime review: Session fixture cleanup | observed | Not specified | local PHP CLI | Isolated fixture directory removed=true | not_established |
| PHP runtime review: Administrative authorization: fixed role policy | observed | Not specified | local PHP CLI | Administrator allowed; member and anonymous denied=true | not_established |
| PHP runtime review: Session timeout: fixed boundary policy | observed | Not specified | local PHP CLI | Fresh accepted; idle and absolute boundary denied=true | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |
| Explicit authorization policy decision for policy-insecure | observed | authorization-decision-report.json | http://127.0.0.1:8080/protected-report-insecure.php | Workflow matched: matched; source policy outcome: violation_candidate; expected access: deny | not_established |
| Explicit authorization policy decision for policy-secure | observed | authorization-decision-report.json | http://127.0.0.1:8080/protected-report.php | Workflow matched: matched; source policy outcome: denied; expected access: deny | not_established |
| PHP runtime disclosure | observed | Not specified | local PHP CLI | Fixed typed data and identity decision controls | not_established |
| PHP runtime review: Data schema: typed positive and negative controls | observed | Not specified | local PHP CLI | Valid object accepted; wrong type, extra field, range and malformed data rejected=true | not_established |
| PHP runtime review: Strict comparison: scalar type boundaries | observed | Not specified | local PHP CLI | Same-type identity accepted and mismatched scalar types rejected=true | not_established |
| PHP runtime review: Authorization: resource ownership and typed identity | observed | Not specified | local PHP CLI | Owner accepted; other identity and wrong owner type denied=true | not_established |
| PHP runtime review: Authorization: role and authentication boundary | observed | Not specified | local PHP CLI | Admin accepted; member and anonymous denied=true | not_established |
| PHP runtime review: Session policy: revoked context and unknown action | observed | Not specified | local PHP CLI | Revoked context and unknown action denied=true | not_established |
| Assessment coverage | no_reported_findings | Not specified | Not specified | No findings in completed report; no assertion of secure configuration. | Not specified |

## Negative controls and non-demonstrations

No entries in the supplied reports.

## Operator-attested manual evidence (not automated)

No entries in the supplied reports.

## Vulnerability and exploitability matrix

Severity is source-reported; risk is a qualitative evidence-scoped review level, not CVSS. Potential levels are provisional. Confidence is an evidence label. OWASP Top 10:2025 mappings are indicative.

| Reference | Category | Severity | Risk level | Confidence | CWE | OWASP | Exploitability / impact scope | Remediation |
|---|---|---|---|---|---|---|---|---|
| confirmed:1 | Controlled PHP object instantiation during deserialization | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | CWE-502 | A08:2025 Software or Data Integrity Failures | source_described_effect; Harmless PHP __wakeup marker invoked (source-described); no gadget chain demonstrated; Not established beyond source evidence | Avoid unserialize on untrusted input; prefer JSON and typed validation, or reject objects. |
| confirmed:2 | Controlled PHP numeric-string loose comparison allows mismatched token | medium | medium | source_confirmed; Source classified the finding as confirmed; effect is source-described and limited to its documented scope. | Not specified | Not specified | source_described_effect; Mismatched numeric-string token accepted by fixture (source-described); no real account bypass; Not established beyond source evidence | Use strict typed validation and hash_equals for appropriate string secrets. Avoid loose equality for authorization decisions. |
| potential:3 | PHP technology disclosure | info | provisional_informational | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Consider disabling expose_php and avoid unnecessary technology disclosure. |
| potential:4 | Potentially exposed phpinfo page | medium | provisional_medium | heuristic_review_required; Potential evidence requires independent validation of the finding and its impact. | Not specified | A02:2025 Security Misconfiguration | not_established; not_established; Not established beyond source evidence | Remove or restrict publicly accessible phpinfo pages. |
| observation:5 | PHP object deserialization | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:6 | PHP loose comparison bypass | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:7 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:8 | PHP runtime review: Loose comparison: fixed type controls | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Use explicit validation and strict comparisons for security-sensitive decisions. |
| observation:9 | PHP runtime review: Deserialization: fixed data roundtrip | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Prefer JSON with explicit schema validation for untrusted data. |
| observation:10 | PHP runtime review: Deserialization: object class restriction | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Avoid unserialize on untrusted input; migrate to validated data formats. |
| observation:11 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:12 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:13 | PHP runtime review: Session cookie configuration | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review actual HTTPS responses and enforce appropriate cookie attributes. |
| observation:14 | PHP runtime review: Session rotation control | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Regenerate session identifiers after authentication and privilege changes. |
| observation:15 | PHP runtime review: Session destruction control | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Invalidate server-side sessions at logout. |
| observation:16 | PHP runtime review: Session fixture cleanup | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Isolate diagnostic session storage. |
| observation:17 | PHP runtime review: Administrative authorization: fixed role policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Enforce authorization server-side for each administrative action. |
| observation:18 | PHP runtime review: Session timeout: fixed boundary policy | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Enforce idle and absolute expiration server-side. |
| observation:19 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:20 | Explicit authorization policy decision for policy-insecure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:21 | Explicit authorization policy decision for policy-secure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Review protected-resource policy if an unexpected access outcome occurs. |
| observation:22 | PHP runtime disclosure | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |
| observation:23 | PHP runtime review: Data schema: typed positive and negative controls | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Use explicit validated data schemas with bounded decoding. |
| observation:24 | PHP runtime review: Strict comparison: scalar type boundaries | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Validate types and use strict comparisons. |
| observation:25 | PHP runtime review: Authorization: resource ownership and typed identity | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Enforce ownership and explicit typed identity checks on each protected resource. |
| observation:26 | PHP runtime review: Authorization: role and authentication boundary | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Apply server-side role and authentication checks to administrative actions. |
| observation:27 | PHP runtime review: Session policy: revoked context and unknown action | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Enforce revocation server-side and deny unknown actions by default. |
| observation:28 | Assessment coverage | not_rated | not_rated | inconclusive_or_observed; Observation or incomplete evidence does not establish a vulnerability or its effect. | Not specified | Not specified | not_established; not_established; Not established beyond source evidence | Not specified |

## Scope and interpretation

- Reports from independent targets and configurations are separate assessments; findings are not merged into a single live target.
- Confirmation and impact are limited to each source's stated verification scope; no new testing or exploitation is performed.
- A negative control means the configured test did not demonstrate the issue; it does not prove absence of vulnerabilities.
- Manually submitted browser evidence is operator-attested and is never counted as an automatically verified Vulnora finding.
- Legacy command, deserialization and loose-comparison reports without explicit controls remain inconclusive. Neither a filename nor absence of a finding establishes security.

**Review requirement:** Verify authorization, target boundaries, evidence artifacts, severity and remediation before presenting this summary as a formal penetration testing report.
