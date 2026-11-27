# Vulnora v0.96.1 — evidence recording

Source-only update. Explicit command fixture diagnostics are recorded based on the existing verification operation, not the workflow name. Parameter assessment outcomes are also represented in assessment_results. The unified report accepts normalized command fixture outcomes without duplicating parameter assessment records.

No changes to verification inputs, scope, or HTTP requests. Older reports must be regenerated; missing evidence is not retroactively classified.

Run go test ./... -count=1, go vet ./..., and go build -o vulnora.exe ./cmd/vulnora before using the release. The complete source archive includes an older executable; rebuild it. Go validation is pending on Windows.
