# Vulnora v0.99.37 — Offline Branch Evidence Review (incremental)

## Included and proven

- New **offline**, non-executable Go branch evaluator `tools/branchreview`.
- Reconciles a reviewed `candidate_workflow.json` with actual `reviewed_bounded_workflow` execution results.
- Supports conditional **review** gates based on observed `response.compare` evidence; downstream results remain review-only.
- Rejects foreign target, reordered/extra executed steps, changed form IDs, unexpected operations, request-count budgets, duplicate step IDs, and cross-form prerequisites.
- Missing/inconclusive evidence cannot become vulnerability confirmation or authorize requests.
- Full Go suite, `go vet`, Linux native build, Windows cross-build and historical v0.82 offline smoke test passed in the build environment.

## Install

Extract ZIP at the project root, preserving `internal/` and `tools/`. No existing files are overwritten. This is a **component milestone**; the main scanner and `tools/releasecheck` still report core v0.99.36 until a complete integrated release has been validated.

```powershell
go test ./... -count=1
go vet ./...
go run ./tools/branchreview -plan .\candidate-v082\candidate_workflow.json -result .\workflow-v082.json -output .\branch-review-v09937.json
Get-Content .\branch-review-v09937.json -Raw | ConvertFrom-Json | Select-Object -ExpandProperty decisions | Format-Table
```

## Scope limitations and next engineering work

- This is **retrospective branching**, not automatic conditional network execution. Generalized multi-vulnerability chaining is **not yet demonstrated**.
- This adds no new R2/R3/R4/R7/R8 live detection or proof. Their controlled positive/negative runtime tests and mentor scope acceptance remain open.
- Severity recommendations are not approved. No changes to original source hashes or acceptance status.
- No new API or HTTP requests are initiated by this tool.
