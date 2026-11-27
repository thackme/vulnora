# P368 — M6 / P09 / P15 targeted acceptance verification

This patch adds **only two Go regression test files**. No production source, scope files or approval statuses were modified.

## Changes
- `internal/assessment/p368_reporting_acceptance_test.go`: from a realistic completed scanner report, build the offline unified report; verify required URL, category, evidence, confidence, impact scope and remediation; write JSON/Markdown/HTML; check cross-format content and escape unsafe HTML.
- `internal/advisory/p368_refresh_acceptance_test.go`: exercise mock NVD failures (HTTP 503, malformed JSON, incomplete results, unexpected pagination); confirm atomic rollback and unchanged last-successful refresh metadata.

## Windows commands
Unzip at repository root, retaining paths:

```powershell
go test ./internal/assessment ./internal/advisory -run 'TestP368' -count=1
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
```

Optional **offline** report generation using your saved scan file:

```powershell
.\vulnora.exe evidence-report -inputs ".\p368-r3-php-policy.json" -output ".\p368-report.json" -markdown ".\p368-report.md" -html ".\p368-report.html"
```

Advisory tests deliberately use a mock local HTTP endpoint, **not** live NVD, to make failure and rollback tests deterministic. A repeatable public refresh and scheduling configuration should be reviewed separately before final P09 signoff.

## Limitations
- Acceptance-test proof is not reviewer approval. `release/v1-scope.json` stays unchanged.
- The test verifies reporting of populated source fields. An individual source may not provide a reliable impact or remediation; the report must preserve this uncertainty.
- Existing real PHP samples represent only their scoped environments; no broader vulnerability claims are made.
