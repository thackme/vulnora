# Vulnora v0.99.24 — Discovery inventory scope review

Offline inventory retains out-of-scope entries as manual-review data, clears their candidate operations and form bindings, and consistently normalizes form method/field keys. Existing discovery and classification rules are unchanged; no new network requests or active probes.

## Windows acceptance

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe input-inventory -report mutillidae-traversal-v094.json -output inventory-v09924.json
$r = Get-Content inventory-v09924.json -Raw | ConvertFrom-Json
$r.summary
$r.inputs | Format-Table method,parameter,category,decision -AutoSize
```

Check that input hints are not represented as findings. Scope review does not grant authorization or certify complete discovery.
