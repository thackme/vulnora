# Vulnora v0.99.20 — Local path policy controls

Adds a CLI-only diagnostic with synthetic files in a private temporary directory. Tests canonical directory containment (including sibling-prefix rejection), fixed identifier allowlisting, and fixture cleanup. No HTTP requests, user-supplied path reads, or PHP inclusion execution. Existing HTTP evidence remains unchanged and separate. The new local review is observational, not a remote vulnerability confirmation or negative control.

## Windows validation

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
cmd /c "php tools\runtime-path-review.php > runtime-path-v09920.json"
Get-Content runtime-path-v09920.json
.\vulnora.exe evidence-report -inputs "fi-vulnerable-v095.json,fi-secure-v095.json,traversal-positive-v0993.json,traversal-secure-v0993.json,runtime-path-v09920.json" -output evidence-path-v09920.json -markdown evidence-path-v09920.md -html evidence-path-v09920.html
Start-Process .\evidence-path-v09920.html
```

Expected: three new observed diagnostic reviews if all controls pass; prior LFI and traversal outcomes unchanged. Actual endpoint filesystem boundary crossing and unrestricted file access remain unverified.
