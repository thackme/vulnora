# Vulnora v0.99.37 Phase 5 — Evidence and Selection Proof Integration

**Baseline**: user-supplied `vulnora(3).zip` (23 November 2026). This ZIP is an incremental source patch; it does not replace the original project or modify the scanner version string.

## Implemented

- `tools/finalacceptance`: optional `-lab-coverage <coverage-v09937-phase4.json>` validates nine named PHP lab checks with their R2/R3/R4/R7/R8 mappings, individual statuses, 22 requests and required scope limitations. Records a SHA-256 of exact input bytes, including a UTF-8 BOM if present. No HTTP is sent by this audit.
- Explicit R2 runtime diagnostic: the PHP CLI-server fixture confirms its SAPI only. CGI argument injection, worker memory/state, stale request state and PHP2Shell exploitability remain `not_assessed`.
- `-selection-review <selection_review.json> -selected-workflow <candidate_workflow.yaml> -selected-run <selected-execution.json>` optionally checks that the generated form choice, observed-only dependency, and actual bounded conditional execution are structurally consistent. Records hashes for the three artifacts, checks selected binding and request counts.
- Fail-closed tests for duplicate/missing/failing fixture checks, wrong requirement, bad target, count and budget anomalies, altered dependency, mismatched executed form and incorrect execution decision.
- Original 42 evidence source files, hashes and independent human severity reviews remain unchanged. The overall release status remains `review_required` until human requirements acceptance is properly recorded.

## Windows validation (PowerShell)

From the project directory, merge the ZIP, preserving `tools/finalacceptance/` paths:

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
```

If the Phase 3 selection directory already exists, execute **only against your approved local lab** to produce a report for the generated workflow:

```powershell
.\vulnora.exe request-workflow `
  -config .\selected-v09937-phase3\candidate_workflow.yaml `
  -plan
.\vulnora.exe request-workflow `
  -config .\selected-v09937-phase3\candidate_workflow.yaml `
  -conditional -authorize-lab -active `
  -output selected-run-v09937-phase5.json
```

Audit all the collected evidence:

```powershell
go run ./tools/finalacceptance `
  -report evidence-consolidated-v09936.json `
  -manifest evidence-consolidated-v09936-manifest.json `
  -root . `
  -lab-coverage coverage-v09937-phase4.json `
  -selection-review selected-v09937-phase3/selection_review.json `
  -selected-workflow selected-v09937-phase3/candidate_workflow.yaml `
  -selected-run selected-run-v09937-phase5.json `
  -reviews review-v099362-draft.json `
  -output final-acceptance-phase5.json
```

If `-reviews` is omitted, the independent human review is not evaluated, and the result remains under review. For the existing evidence, the expected automated result is **10 passed, 1 review required**, and overall `review_required` (not `accepted`). When the HTTP service or result differs, the workflow proof may correctly fail; inspect generated evidence, do not alter findings to force acceptance.

```powershell
$a = Get-Content .\final-acceptance-phase5.json -Raw | ConvertFrom-Json
$a.status
$a.automated_checks | Format-Table id,status,detail -Wrap
$a.lab_coverage_review
$a.workflow_selection_proof
```

## Acceptance limits

This phase verifies **audit consistency** across three evidence streams: historical 42-source reports, a purpose-built PHP lab and a bounded conditional GET workflow. A source SHA-256 detects byte changes relative to the recorded digest; it is not an authenticity signature. Matching output fields do not cryptographically establish that the reported process executed a particular configuration. These checks do not prove general PHP deployment compatibility, memory corruption, arbitrary exploit chaining, or mentor approval. Four historical source severities remain unrated pending independent review.
