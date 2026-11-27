# Vulnora v0.99.36.2 — Evidence-based severity review (draft)

> **Status:** Analyst proposal only. No ratings have been approved, no reviewer/date is claimed, and the original evidence is immutable. Proposed ratings are not CVSS scores or verified deployment risk.

| Finding | Lab effect proven | Proposed rating | Still unknown |
|---|---|---|---|
| `confirmed:3` — SQL injection | Two matching boolean-predicate control sets changed semantic record selection with stable response digests. | **High (provisional)** | Only controlled, read-only SQL query influence within an authenticated DVWA low-security endpoint was verified; actual sensitive data exposure, modification and privilege escalation were not shown. |
| `confirmed:4` — Reflected HTML injection | Two independent inert markup probes returned as unescaped HTML. | **Low (provisional)** | No JavaScript execution or DOM effect was shown by this source report. The related browser XSS report is separate; this record must not claim its effects. |
| `confirmed:6` — Command injection | Two controlled separator-and-echo probes produced complete distinct output lines on the command endpoint. | **High (provisional)** | Only non-destructive marker execution in a designated lab was demonstrated; arbitrary command reach, sensitive data access, persistence and privilege escalation were not established. |
| `confirmed:7` — Reflected XSS | Chromium browser automation observed independent DOM attribute mutations from reflected event-handler probes, with clean baseline controls. | **Medium (provisional)** | Execution is evidenced only in the authenticated approved DVWA browser lab; theft of cookies, data exfiltration, takeover and cross-user impact were not shown. |

## Severity decision procedure

For every finding, the designated reviewer must verify the exact source report and hash, confirm the demonstrated effect, assess target permissions and business impact, and choose `rated` or `retain_unrated` with a dated rationale. Do not copy provisional ratings directly without that review. The review file is intentionally `pending` with empty reviewer and date.

## Requirement evidence plan

| ID | Requirement | Next controlled test / analysis | Required evidence |
|---|---|---|---|
| `R2` | PHP memory/stale-state/CGI | Use an explicitly approved PHP CGI or worker lab; record actual SAPI/handler and version. Verify negative controls and memory/state isolation; do not simulate a real flaw and mark it confirmed. | CGI configuration, OS/runtime and request-isolation logs with versions and controls. |
| `R3` | File upload storage | On a disposable authorized app, upload a harmless marker, establish actual storage destination, verify file type policy, test that uploaded content is not executed and observe cleanup. | Storage path, content policy response, non-execution verification and cleanup log. |
| `R4` | Deserialization | Run safe vulnerable and secure endpoints with typed values and inert canaries; demonstrate distinct behavior and show secure negative control. Avoid executing gadget chains. | Authenticated/anonymous context, exact object type, benign probe outcomes, secure negative case. |
| `R7` | Path traversal | Use an authorized canary outside a configured application document root, with a known boundary and a secure endpoint negative control. No sensitive OS files. | Document-root boundary proof, canary location, response and negative control. |
| `R8` | Authentication and session | In a lab inspect Set-Cookie attributes and test anonymous vs authorized/unauthorized roles against admin-only endpoint; verify session rotation and denial behavior with synthetic accounts. | Redacted cookie attribute inventory, roles tested, deny/allow responses and session-policy scope. |
| `M3_patterns` | Pattern coverage | Review R1 through R9 mapping and show positive/negative outcomes for supported categories; explicitly tag unimplemented and unverified behavior. | Traceability matrix and reference to verified case evidence. |
| `M5_exploitability` | Exploitability risk | Reconcile unverified prerequisites, impact assumptions and separately reviewed severity decisions; demonstrate conservative unknown classification. | Four reviewed severity records, risk assumptions, unknown handling. |
| `dynamic_selection` | Automatic workflow selection | Demonstrate a discovered GET parameter selects an eligible workflow while unsafe POST input remains blocked awaiting approval. | Offline selection report and authorization-bound execution trace. |
| `chaining` | Workflow branching/chaining | Use authorized bounded 2-step workflow with a dependency; verify same-target binding, budget exhaustion behavior, fail-closed branching and evidence correlation. | Plan, approved execution trace, negative controls and request totals. |
| `real_world_compatibility` | PHP app support | Run on at least two differing authorized PHP apps/SAPIs and catalog form discovery, authentication, GET/POST, failures and unsupported cases. | Target/version inventory and comparable app coverage matrix. |

## Running the existing acceptance validator

Copy `review-v099362-draft.json` into the Vulnora project root without overwriting the original. It includes draft rationale only and leaves all human decisions pending. After actual review, you can edit decisions and reviewer details in a separate reviewed copy.

```powershell
go run ./tools/finalacceptance `
  -report evidence-consolidated-v09936.json `
  -manifest evidence-consolidated-v09936-manifest.json `
  -root . `
  -reviews review-v099362-draft.json `
  -output final-acceptance-draft.json
```

Expected result remains `review_required` while decisions are pending. This is by design.

A mentor approval must be authentic and linked to source evidence; it cannot be inferred from passing tests.
