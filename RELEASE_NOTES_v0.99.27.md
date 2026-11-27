# Vulnora v0.99.27 — Risk and evidence confidence

The unified assessment matrix now distinguishes source-described effects from unestablished exploitability, preserves source descriptions for audit, and explains the basis for confidence. Potential, observation, negative-control and manual rows cannot promote source claims into established exploitability. Existing qualitative risk levels are unchanged; no CVSS score or independent exploit verification is inferred. JSON, Markdown and HTML expose the new classification. No network activity is added.

## Windows acceptance

Run `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora`, and `go test ./internal/assessment -run 'TestV09927|TestV09910' -v -count=1`. Regenerate the consolidated report and review the assessment matrix fields. Windows tests pending.
