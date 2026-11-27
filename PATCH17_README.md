# Vulnora Patch 17 — R4 reconciliation allowlist

Incremental change for `tools/v09948full`. No scanner, operator, workflow, or acceptance policy changes.

- Maps exact workflow IDs `php-controlled-deserialization-vulnerable` and `php-controlled-deserialization-secure` to R4, in addition to existing `r4-serialization-input-surface`.
- Preserves recorded outcome verbatim from `workflow_outcomes`, `parameter_assessments` and `findings`, with deployment/file/SHA256 provenance.
- Keeps unknown workflow IDs unmapped. No inference from absence of findings.
- Adds tests for exact mapping, nested SHA256 integrity, positive and negative record preservation, unknown IDs, and provenance.

## Apply
Back up `tools/v09948full/live.go`, then extract this archive at Vulnora project root, overwriting `live.go`.

## Validate
`go test ./tools/v09948full -count=1 -v`
`go test ./... -count=1`
`go vet ./...`
`go run ./tools/v09948full -deployments release/v09948-deployments.json -output v09948-full-review-live-p17.json`

Verify `areas[].live_evidence` for R4 includes one `confirmed` parameter assessment, one `assessed_no_finding` parameter assessment, and matching origin `php8512-local-r4-fixture`. Overall decision must remain `review_required`. No rescans or manifest changes required.
