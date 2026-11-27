Vulnora v0.99.50 — reporting/provenance hardening (focused patch)

Changes:
- evidence-report refuses to overwrite an input report or manual evidence through output filename collisions, including paths resolving to the same existing file through a symlink.
- evidence-report refuses duplicate JSON/Markdown/HTML output destinations.
- Markdown table cells escape untrusted HTML characters, retaining evidence text without allowing arbitrary HTML tags to render.
- Added focused regression tests in both cmd/vulnora and internal/assessment.

Apply:
Extract this ZIP into your existing Vulnora repository, preserving directory structure, overwriting cmd/vulnora/main.go and internal/assessment/unified_markdown.go.

Windows validation:
cmd /c "go test -count=1 -run TestV09950 ./cmd/vulnora ./internal/assessment"
cmd /c "go test ./... -count=1"
go vet ./...
go build -o vulnora.exe ./cmd/vulnora

This patch changes no workflow or operator definitions and sends no network requests.
