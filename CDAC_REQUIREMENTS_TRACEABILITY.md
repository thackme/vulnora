# C-DAC Project 4 requirement traceability

v0.99.24 strengthens offline discovery inventory scope review and normalized method/field binding. Out-of-scope entries require manual review with no candidate operations. Existing pattern hints remain non-findings; no new active scan capability. v0.99.23 Windows regression and seven-source evidence review passed.

v0.99.23 strengthens R5/R6 offline control evidence classification: missing diagnostics or endpoint/parameter binding are inconclusive; legacy command results no longer infer negative controls from filenames. Existing bounded confirmed source findings remain separate. No new HTTP probes and no blanket coverage claim. v0.99.22 Windows tests and session fixture controls passed.

v0.99.22 adds isolated CLI session rotation/destruction controls, cookie policy configuration and fixed role/timeout decisions. R8 application authorization and administrative exposure remain separately scoped; local policy checks do not establish remote access control. v0.99.21 Windows tests and three local data controls passed.

v0.99.21 adds fixed CLI data controls for typed comparison, scalar/array decoding and object-class denial. R4 and R8 retain their scoped application evidence; legacy inconclusive endpoint results are not reclassified by local PHP semantics. v0.99.20 Windows regression and all three local path-policy checks passed.

v0.99.20 adds a CLI-only synthetic canonical-directory and fixed-identifier policy diagnostic. R1 and R7 retain separate evidence; the diagnostic does not prove an application endpoint crosses a filesystem boundary. v0.99.19 Windows regression and the four upload fixture controls passed; the historical secure-upload report remains inconclusive.

v0.99.19 adds a dedicated loopback upload fixture with benign fixed text, filename and MIME policy controls, server-side content classification and explicit temporary-file removal. No persistent storage or executable upload tested. R3 remains open for deployment-specific storage and execution-risk evaluation; R2 progress cleanup remains open. v0.99.18 Windows regression and fixture execution succeeded.

v0.99.18 adds a loopback-only benign multipart field lifecycle fixture and session upload progress policy review. This does not establish worker reuse, actual file upload cleanup, unsafe multipart handling or stale runtime internals. v0.99.17 Windows regression and local diagnostic succeeded; R2 remains open.

v0.99.17 adds defensive policy interpretations and an optional local CLI allocation diagnostic. R2 is not closed: CLI behaviour does not establish web worker memory safety or CGI argument handling. The v0.99.16 Windows integration passed with 36 reports, zero missing.

Source: mentor document, Project 4 - PHP Website Vulnerability and Exploitability Assessment Utility. This is a release-candidate review, not mentor approval. Evidence references identify operator-reported lab artifacts; rerun consolidation to verify availability. No claim of complete vulnerability detection.

v0.99.11 adds configuration review completeness, explicit missing/ambiguous evidence, and remediation for memory, multipart/upload, session upload and CGI policies. R2 remains partial: operational behavior and runtime internals are not established by disclosures.

v0.99.12 adds offline review of enabled named file inputs and POST multipart metadata. R3 remains partial: metadata does not demonstrate acceptance or server-side enforcement. v0.99.11 Windows tests, vet, build and runtime review were operator-validated after correcting the regression test assertion; PDF presentation remains unverified.

v0.99.13 tightens traversal evidence classification: explicit completed-source diagnostics and parameter binding are required for a scoped negative control or observed marker. Unknown diagnostics remain inconclusive. R7 remains partial: filesystem boundary crossing is not established. v0.99.12 Windows tests, vet, build and both form observations were operator-validated.

v0.99.14 preserves measured session timeout evidence and distinguishes unsupported outcomes from source-observed controls. Legacy deserialization and loose-comparison non-findings remain inconclusive unless explicit controls exist. v0.99.13 Windows tests, vet, build and paired traversal evidence were operator-validated. R4/R8 retain scoped evidence; independent identity, administrative exposure and actual gadget chains are not established. R2/R3/R7 remain partial; this release does not close those operational gaps.

v0.99.15 records advisory catalog counts, curated date, last successful refresh and freshness at scan time. Unified evidence retains source confidence, references and unverified prerequisites. Existing qualitative risk policy remains unchanged; catalog recency is not proof of completeness or exploitability. v0.99.14 Windows tests and session evidence were operator-validated.

## Nine fixed investigation areas

| ID | Requirement | Implementation and evidence | Readiness / limitation |
|---|---|---|---|
| R1 | File inclusion and exposed paths | Controlled local canary; fi-vulnerable-v095.json, fi-secure-v095.json | Demonstrated in lab; unrestricted access not established |
| R2 | Memory handling, stale state, unsafe multipart/session upload progress, CGI argument injection | Runtime SAPI, configuration and reconciled version; runtime-v0999.json; advisory prerequisites | Partial: passive indicators only; memory safety, actual worker reuse, multipart behavior and CGI injection conditions unverified; no RCE claim |
| R3 | Upload functionality, type validation, filename handling, executable risk | php-upload.json, php-upload-secure.json; passive upload configuration | Partial: benign retrieval demonstrated; other behaviors and executable risk not established |
| R4 | Unsafe deserialization indicators | deser-vulnerable-v086.json, deser-secure-v086.json | Controlled marker only; arbitrary gadget execution not established |
| R5 | User input reaching system commands | command-vulnerable-v0961.json, command-secure-v0961.json; dedicated DVWA reports | Bounded fixture evidence; no unrestricted execution claim |
| R6 | SQL input handling and error behavior | dvwa-low-v085.json, dvwa-high-v085.json, mutillidae-sql-auth-v090.json | Scoped evidence; not every input tested |
| R7 | Paths outside intended directories | traversal-positive-v0993.json, traversal-secure-v0993.json | Partial: controlled response and scoped non-demonstration; filesystem boundary crossing unverified |
| R8 | Authentication, sessions, cookies, administrative exposure | auth-session-v065.json, session reports, authorization-decision-report.json; auth discovery and workflows | Scoped assessment; administrative surface coverage and user identity must be reviewed separately |
| R9 | PHP configuration and information disclosure | runtime-v0999.json; header, phpinfo, allowlisted configuration observations | Passive observed values and potential findings; actual adverse effects unverified |

## Six mandatory modules

| Module | Evidence / implementation | Acceptance |
|---|---|---|
| Website reconnaissance | Scanner, input inventory, forms, technology and header discovery | Implemented; scope/coverage dependent |
| PHP vulnerability intelligence | Structured advisory database, explicit refresh, Windows scheduled task | Implemented; operator reported successful scheduled execution; verify current refresh |
| Vulnerability pattern detection | Scanner, rules, workflows, inventory, nine-area mapping above | Partial across required areas; R2/R3/R7 require further validation |
| Safe validation | Bounded, non-destructive lab workflows and positive/negative controls | Implemented where feasible; scope and controls must be reviewed |
| Exploitability assessment | Evidence-scoped qualitative risk policy in report_matrix.go | Implemented; Windows validation pending; business impact not independently rated |
| Report generation | JSON/Markdown/HTML, PDF via print, source references, confidence, impact and remediation | Implemented; final version PDF review pending |

## Risk policy

Confirmed source evidence with recognized severity receives that qualitative level only for the demonstrated scope. Potential findings receive provisional levels; unknown severity, observations, manual evidence and negative controls remain not rated. This is not CVSS, an independent business impact calculation, or an assertion of exploitability outside the test. Review each prerequisite and limitation before accepting risk.

## Release acceptance

- [ ] Run Windows tests, vet and build using v0.99.16 (`Validate-VulnoraRelease-v09916.ps1`).
- [ ] Consolidate 36 expected source reports, including runtime-v09915.json and both v0.99.12 upload form reports. Verify acceptance manifest hashes. Missing sources are fatal.
- [ ] Check matrix risk levels, impact limits, source provenance and generator version in JSON, Markdown and HTML/PDF.
- [ ] Review partial R2/R3/R7/R8 coverage and scoped R4 evidence with mentor; determine whether additional controlled validation or documented limitations satisfy the assessment scope.
- [ ] Confirm periodic advisory update history and authorization boundaries.
- [ ] Approve release scope with mentor before declaring v1.0.0.

## v0.99.36 — Audited acceptance (not automatic approval)

The offline finalacceptance tool checks original source hashes, manifest completeness, matching report counts and version; audits all nine fixed vulnerability areas and six mandatory modules; records outstanding operator/mentor review items. v1.0.0 is blocked until explicit project scope sign-off. Fail-closed unit tests cover missing file, modified file and version mismatch. Source-level tests and runtime smoke tests are **not** equivalent to demonstrating all vulnerability-specific conditions.
