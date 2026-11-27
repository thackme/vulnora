# Vulnora v0.99.4 — Workflow evidence integration

This incremental source update changes offline evidence aggregation only. Existing scanning and verification operations are unchanged.

- Generic SQL GET and POST parameter assessments use the existing SQL injection taxonomy (CWE-89, indicative only).
- Observed parameter outcomes remain observations; skipped and not-assessed outcomes are retained as coverage limitations, never negative controls.
- Existing confirmed findings remain source-classified; parameter observations do not establish exploitability.
- Directory scope is documented: a root-level PHP target allows same-origin root-directory checks. Use a dedicated lab directory to narrow the scope.

## Windows validation

Run `go test ./... -count=1`, `go vet ./...`, and `go build -o vulnora.exe ./cmd/vulnora`. Rebuild existing evidence reports without running new scans. Verify that skipped outcomes appear as observations and that prior confirmed findings are unchanged.

No new active verification operators or payloads are introduced.
