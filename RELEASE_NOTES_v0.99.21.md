# Vulnora v0.99.21 — Local PHP data policy controls

Adds a CLI-only diagnostic using fixed synthetic integer/string values, a trusted array roundtrip, and an inert built-in object with class reconstruction disabled. No external input, gadget chains, credentials, or HTTP requests. Local observations do not replace application-specific negative controls or resolve legacy inconclusive endpoints.

## Windows acceptance

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
cmd /c "php tools\runtime-data-review.php > runtime-data-v09921.json"
Get-Content runtime-data-v09921.json
.\vulnora.exe evidence-report -inputs "deser-vulnerable-v086.json,deser-secure-v086.json,loose-vulnerable-v086.json,loose-secure-v086.json,runtime-data-v09921.json" -output evidence-data-v09921.json -markdown evidence-data-v09921.md -html evidence-data-v09921.html
Start-Process .\evidence-data-v09921.html
```

Expected: three observed local controls, preserved historical findings and inconclusive secure endpoint reports. Any failed local control remains inconclusive.
