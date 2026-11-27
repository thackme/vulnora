# C-DAC Project 4 — Release readiness

Assessment against the original nine required areas; not a statement of C-DAC approval or comprehensive security coverage.

v0.99.10 adds qualitative evidence-scoped risk levels and impact scope to the report matrix. See CDAC_REQUIREMENTS_TRACEABILITY.md for the detailed mentor requirement mapping and remaining acceptance gates.

v0.99.9 reconciles existing PHP version disclosures for advisory review and adds context-specific configuration review guidance. Exact version agreement is self-reported evidence, not verification of vendor patch state. Conflicting or incomplete evidence remains unassessed. Upload behavior and filesystem boundary crossing remain subject to their separate evidence limitations.

v0.99.8 adds passive, allowlisted configuration disclosure observations for memory limits, upload sizing, session upload progress, CGI redirect policy and error display. These are contextual configuration data, not verified exploit prerequisites. Runtime memory safety, stale worker state, unsafe parsing and argument injection remain unverified.

| Area | Evidence and scope |
|---|---|
| File inclusion | Controlled canary evidence; unrestricted read or execution not established. |
| Memory handling, stale state, CGI argument injection | Version and SAPI observations, advisory prerequisites and review only; no live memory corruption, worker state, CGI argument handling or RCE confirmation. Multipart/session-upload-progress vulnerability conditions remain unverified. |
| Upload | Benign text retrieval fixture; executable upload, unrestricted filenames and file-type bypass not established. |
| Deserialization | Controlled object-instantiation marker only; no arbitrary gadget execution. |
| Command injection | Bounded local fixture and approved DVWA evidence; no unrestricted execution claim. |
| SQL injection | Controlled SQL evidence and separate observations; not every discovered input assessed. |
| Path traversal | Synthetic marker response only; filesystem boundary crossing not established. |
| Authentication and sessions | Review explicit session and policy observations; controls are configuration-specific. |
| PHP configuration | Header and diagnostic-page evidence; configuration heuristics remain potential. |

## Module readiness

- Reconnaissance, structured advisories, bounded workflow validation and report generation are implemented.
- Pattern coverage is incomplete for memory/state/CGI conditions. Do not represent advisory matching as exploitability confirmation.
- Severity is source-reported; risk levels combine evidence classification and severity. Potential levels are provisional; no CVSS score or comprehensive contextual risk estimate is computed.
- Advisory refresh is explicit; periodic operation requires separate scheduler configuration and validation. Vendor advisories can be reviewed independently of NVD coverage.
- LLM authoring and web UI are deferred; neither is required by the supplied Project 4 specification.

## Release gates

### Traceable evidence (v0.99.7)

| Requirement | Implementation / evidence | Remaining validation |
|---|---|---|
| Discovery and real-time assessment | scanner, inputinventory, workflow; Windows regression | Authorized target-specific scope |
| File inclusion | fi-vulnerable-v095.json; fi-secure-v095.json | Controlled file only |
| Runtime memory/state/CGI | runtime-v0992.json; advisory metadata and SAPI prerequisite review | Exact patch/version, runtime conditions and exploitability unverified |
| Upload | php-upload.json; php-upload-secure.json | Benign retrieval only; legacy negative control inconclusive |
| Deserialization | deser-vulnerable-v086.json; deser-secure-v086.json | No gadget chain proof |
| Command injection | command-vulnerable-v0961.json; command-secure-v0961.json | Bounded marker only |
| SQL injection | dvwa-low-v085.json; dvwa-high-v085.json | Scope limited to assessed inputs |
| Traversal | traversal-positive-v0993.json; traversal-secure-v0993.json | Boundary crossing not established |
| Auth/session | session reports and authorization-decision-report.json | Named contexts not independently identity-verified |
| Configuration | runtime-v0992.json and phpinfo/header findings | Review heuristics |
| Periodic advisory update | Register-VulnoraAdvisoryRefresh.ps1 | Verify scheduled execution and last successful refresh on Windows |
| Reporting and risk review | evidence-report JSON, Markdown, HTML | PDF review; source severity, not independent risk score |


- [ ] Windows `go test ./... -count=1`, `go vet ./...`, and executable build pass.
- [ ] Consolidate original completed reports with `Consolidate-VulnoraEvidence-v0996.ps1`; review any missing entries.
- [ ] Review source observations, upload evidence, advisory entries and risk review labels.
- [ ] Confirm no claims exceed the demonstrated effect; disclose incomplete pattern coverage.
- [ ] Verify periodic advisory-refresh setup or document it as not configured.
- [ ] Re-export valid PDF and verify readable tables and source references.
- [ ] Confirm submission scope and limitations with mentor before v1.0.0.
