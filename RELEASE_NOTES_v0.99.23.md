# Vulnora v0.99.23 — SQL and command injection evidence verification

Offline evidence review rejects underspecified negative controls for SQL and command injection. Legacy command reports without explicit outcomes remain inconclusive. Existing confirmed source findings are preserved; no new active testing is introduced. The diagnostics are source-reported, not independently replayed.

## Windows acceptance

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs "dvwa-low-v085.json,dvwa-high-v085.json,mutillidae-sql-auth-v090.json,command-vulnerable-v0961.json,command-secure-v0961.json,dvwa-command-low-v0881.json,dvwa-command-high-v0881.json" -output evidence-injection-v09923.json -markdown evidence-injection-v09923.md -html evidence-injection-v09923.html
Start-Process .\evidence-injection-v09923.html
```

Inspect the source-specific SQL and command results and retain incomplete evidence as inconclusive. These seven historical reports do not establish comprehensive application coverage.
