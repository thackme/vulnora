# Vulnora v0.99.22 — Local session and authorization policy controls

CLI-only isolated file-session lifecycle, cookie configuration snapshot and synthetic role/timeout controls. No real identities, session identifiers in reports, or network requests. Administrative endpoint exposure and effective remote cookie flags remain unverified by this diagnostic.

## Windows acceptance

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
cmd /c "php tools\runtime-session-review.php > runtime-session-v09922.json"
Get-Content runtime-session-v09922.json
.\vulnora.exe evidence-report -inputs "auth-session-v065.json,session-report.json,session-rotation.json,session-expiry.json,session-reuse.json,session-issue.json,absolute-timeout.json,idle-timeout.json,authorization-decision-report.json,runtime-session-v09922.json" -output evidence-session-v09922.json -markdown evidence-session-v09922.md -html evidence-session-v09922.html
Start-Process .\evidence-session-v09922.html
```

Expected: six scoped observations if all controls pass. Cookie observation is a snapshot, not a passing security rating. Preserve historic results and report any failures as inconclusive.
