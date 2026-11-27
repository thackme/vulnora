P366 Batch 7B — Generic evidence-aware reflection scheduling

Apply: Extract the internal/scanner files over your current Batch 7A Vulnora checkout. Do not delete other files.

Changes:
- SQL differential evidence no longer dictates which vulnerability family may assess a parameter.
- At tight budgets, benign reflection triage prioritizes discovered free-text controls with negative results from other workflows over controls already showing positive results. Does not use target/URL names.
- Every attempted benign reflection now records a parameter_assessments outcome (observed, not_observed, or inconclusive). The first eligible overflow candidate records a skipped outcome with budget reason.
- Reflection alone remains potential, never confirmed XSS.

Verified locally: go test ./internal/scanner -count=1; go test ./... -count=1; go vet ./...; go build ./cmd/vulnora.

LIVE REGRESSION: Rebuild CLI then run your authorized DVWA scan with -max-active-requests 24 and a NEW report filename p366-dvwa-batch7b.json.
Expected: generic-sql-get tests the GET text input, command verification retained, and automatic-reflection-triage produces a recorded outcome on an eligible text field. The finding should be potential if reflected, never confirmed XSS.

Status: Does not finish session verification, contextual XSS proof or R1-R9/real-PHP acceptance. No separate new vulnerability-defining workflow was added.
