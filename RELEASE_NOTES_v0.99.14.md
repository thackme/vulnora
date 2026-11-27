# Vulnora v0.99.14 — Remaining vulnerability evidence review

R8 session timeout reporting now retains mode, source outcome, policy interval, measured elapsed time and HTTP response transition. Missing, contradictory or unsupported metadata is inconclusive; no session finding is created. R4 legacy deserialization reports and loose-comparison reports without explicit negative controls are now inconclusive rather than assumed negative. Prior confirmed bounded markers are preserved. No new network or active probe behavior is introduced.

## Windows validation

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs "absolute-timeout.json,idle-timeout.json,authorization-decision-report.json,deser-vulnerable-v086.json,deser-secure-v086.json,loose-vulnerable-v086.json,loose-secure-v086.json" -output evidence-other-v09914.json -markdown evidence-other-v09914.md -html evidence-other-v09914.html
$r = Get-Content evidence-other-v09914.json -Raw | ConvertFrom-Json
$r.observations | Where-Object { $_.category -match 'timeout|deserialization|loose comparison' } | Format-Table category,classification,evidence -Wrap
```

Expected: absolute and idle source timeout controls observed with outcome=secure where the original metadata supports it; legacy secure deserialization and loose comparison reports inconclusive; existing positive findings preserved. The report does not establish universal session security or any arbitrary execution.
