# Vulnora v0.96.0 — explicit validation reporting

Source preview based on the Windows-validated v0.95.0 source.

- Records controlled localhost command fixture outcomes explicitly in parameter assessments: confirmed, not observed, or inconclusive.
- Preserves diagnostic reasons and distinguishes command, file inclusion, and traversal categories in unified evidence aggregation.
- Includes inconclusive parameter assessments as observations, not negative controls.
- Retains legacy named-fixture handling only when no explicit parameter assessments exist.
- Adds regression tests for missing command control responses and filename-independent command/traversal evidence aggregation.

No new network requests, payloads, target scope, or vulnerability probing behavior are introduced.

## Windows verification

Run `go test ./... -count=1`, `go vet ./...`, and `go build -o vulnora.exe ./cmd/vulnora`.
Regenerate the existing localhost command reports using the rebuilt executable, then aggregate them with the existing file inclusion reports.
Older command fixture reports without explicit assessments do not retroactively gain a verified negative result.

The included executable is from the original v0.94.0 archive. This preview has not been compiled in the authoring environment.
