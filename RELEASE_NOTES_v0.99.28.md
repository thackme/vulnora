# Vulnora v0.99.28 — Evidence integrity

Source reports are hashed from the exact bytes parsed. The integrity review lists confirmed rows lacking a usable rating and negative-control row counts per source, including zero counts. JSON, Markdown and HTML expose this review. Hashes do not establish authenticity. No severity is invented and no negative control is reclassified. Compare source-level counts against older reports to explain changes; historical counts alone cannot prove the cause.

## Windows validation

Run `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora`, and `go test ./internal/assessment -run TestV09928 -v -count=1`. Regenerate evidence using a new output prefix. Windows validation pending.
