# Vulnora v0.99.25 — Workflow integrity

- Optional `depends_on` identifies an earlier reviewed step; missing, forward and self dependencies are rejected before execution.
- Dependency provenance is retained in attempted step results. Existing sequential fail-closed behavior is unchanged.
- JSON and restricted YAML reject ambiguous duplicate keys (including case variants); input size and nesting are bounded.
- The existing network ceiling applies even to legacy plans without explicit network budgets.
- No new active operations, payloads, or authorization are introduced. Correlation of observations is not proof of exploitability.

## Acceptance

Run `go test ./... -count=1`, `go vet ./...`, and `go build -o vulnora.exe ./cmd/vulnora` on Windows. Targeted regression: `go test ./internal/inputinventory -run 'TestV09925|TestReviewedWorkflow' -v -count=1`.

Source preview; Windows acceptance remains pending. This does not establish unrestricted workflow chaining or complete vulnerability coverage.
