# Vulnora v0.99.30 — C-DAC final requirements acceptance review

Source: mentor brief, “Project 4: PHP Website Vulnerability and Exploitability Assessment Utility”. This review covers all nine vulnerability areas and all six mandatory modules, including the primary motive of generalized, periodically updated PHP intelligence. It is not a claim of universal vulnerability detection.

Decision: **release candidate; mentor scope sign-off pending.** Native Windows and Kali amd64 acceptance for v0.99.29 passed according to the operator's console logs. v0.99.30 requires a fresh native run and final evidence review.

## Vulnerability coverage

| ID | Mentor area | Evidence already demonstrated | Acceptance boundary / outstanding review |
|---|---|---|---|
| R1 | File inclusion | Local positive/negative canary, DVWA reports, allowlist diagnostic | Scoped demonstration; unrestricted file access or execution not established. |
| R2 | Memory handling, stale state, multipart, session upload progress, CGI arguments | Runtime configuration, SAPI, exact version, curated advisory comparison, benign multipart lifecycle, upload cleanup, local diagnostics | Runtime corruption, worker reuse and CGI argument behavior not established. Mentor must review whether prerequisite indicators suffice; source or controlled deployment review may be needed. |
| R3 | Upload | Upload form discovery, existing upload reports, benign digest/type/name and cleanup retest | File type/name policy demonstrated in fixture, not executable upload risk in arbitrary deployment. Review storage and execution configuration separately. |
| R4 | Deserialization | Legacy positive fixture, local inert-class restriction and trusted data roundtrip | Legacy secure report lacks explicit negative control; application behavior and gadget execution not demonstrated. |
| R5 | Command injection | DVWA positive/negative and fixed harmless localhost marker | Demonstrated only in approved fixtures; no general arbitrary execution claim. |
| R6 | SQL injection | DVWA positive/negative and authenticated Mutillidae evidence | Scoped evidence only; not all query paths or database dialects. |
| R7 | Path traversal | Positive marker observation, secure non-demonstration, synthetic canonical boundary | Positive observation is not a confirmed arbitrary directory escape. Review actual boundary evidence. |
| R8 | Authentication/session | Existing HTTP session/timeout/authorization reports and isolated CLI rotation, destruction, roles and timeout controls | Review actual cookie attributes and real application administrative enforcement; synthetic controls are not remote proof. |
| R9 | Configuration exposure | PHP headers, phpinfo, runtime configuration and SAPI review | Exposure indicators demonstrated; disclosure and actual exploitability remain distinct. |

## Mandatory modules

| Module | Demonstrated implementation | Remaining acceptance check |
|---|---|---|
| Website reconnaissance | Crawl, forms, parameters, headers, cookies, technologies, offline input inventory | Dynamic inputs requiring manual approval remain review items; verify scope coverage and auth behavior on representative authorized deployments. |
| PHP intelligence | Structured curated catalog, discovered CVEs, refresh caching, chronology and Windows daily scheduler | Operator observed 2 curated and 20 discovered records; discovered entries remain unassessed until applicability is established. Verify freshness and provenance; not exhaustive. |
| Vulnerability pattern detection | Indicators and workflows across all nine areas, explicit inventory decisions | R2 behavior-specific evidence and other category boundaries above remain open. Do not equate configuration disclosure with a vulnerability. |
| Safe validation | Controlled lab comparisons, bounded requests, explicit negative evidence, reviewed workflow stop conditions | Confirm negatives are category-specific and no failed or skipped check is reported as safe. |
| Exploitability assessment | Source classifications, qualitative confidence/risk, prerequisites and limitations | Review severity gaps and unknown impact with the mentor; no automatic claim of confirmed RCE from version or configuration. |
| Report generation | JSON, Markdown and HTML, source hashes, evidence integrity smoke checks, browser PDF export | Review final source hashes, evidence details, confidence, impact, affected URL and remediation. PDF export is operator initiated. |

## Workflow and chaining

Reviewed bounded workflow dependency checks, ambiguity rejection and stopping on first inconclusive result have passed on Windows. Offline dependency correlation does not establish a live multi-stage exploit. Do not infer an exploit chain from unrelated sources, targets or sessions. The brief requires investigation of exploitation conditions, not unrestricted automated exploitation.

## Final gates

- [x] All nine areas and six modules traced to the written brief.
- [x] v0.99.29 native Windows and Linux tests, vet, build and synthetic reporting smoke checks reported passed by operator.
- [ ] v0.99.30 native Windows and Linux acceptance artifacts collected.
- [ ] Fresh consolidated evidence with no missing expected reports and source integrity reviewed.
- [ ] Mentor reviews R2, legacy deserialization/comparison controls, traversal and application authorization scope, upload execution/storage limits, advisory applicability, and risk/impact gaps.
- [ ] Mentor accepts the defined assessment boundaries or specifies additional measurable evidence.
- [ ] Stable release authorization.

Record the mentor's decision and evidence references for each outstanding item before marking it accepted. A completed traceability review is not 100% detection coverage. A negative control covers only its configured test. Unknown and inconclusive outcomes must remain visible.
