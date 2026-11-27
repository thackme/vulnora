# Vulnora v0.99.30 — Final requirements acceptance

Release candidate; no new active probes. Adds a final traceability review of the mentor's nine vulnerability areas and six mandatory modules. Updates report generator and native releasecheck version. Retains prior report classification and evidence integrity behavior.

## Verify on Windows and Kali / Linux

From the updated project root on each platform:

```sh
go run ./tools/releasecheck
```

Expected: native tests, vet, build and offline synthetic report smoke test pass, with version `0.99.30` and the appropriate platform in `acceptance.json`. Preserve each acceptance directory. The prior v0.99.29 runs do not certify this update.

## Consolidate on Windows

```powershell
go build -o vulnora.exe ./cmd/vulnora
$extra = @('upload-form-vulnerable-v09912.json','upload-form-secure-v09912.json','runtime-local-v09917.json','runtime-multipart-v09918.json','runtime-upload-v09919-retest.json','runtime-path-v09920.json','runtime-data-v09921.json','runtime-session-v09922.json')
.\Consolidate-VulnoraEvidence-v0996.ps1 -RuntimeReport runtime-v09917.json -AdditionalReports $extra -OutputPrefix evidence-consolidated-v09930
Get-Content .\evidence-consolidated-v09930-manifest.json
Start-Process .\evidence-consolidated-v09930.html
```

Expected 42 distinct input reports, missing zero, assuming all historical reports are retained. Counts depend on source content and deduplication; do not hardcode finding totals. If missing, restore original reports instead of suppressing the error. Verify source SHA-256 against originals. Use a new prefix if files already exist.

Read `CDAC_FINAL_ACCEPTANCE_v09930.md` before approving v1.0.0. Native software acceptance and mentor acceptance are separate gates.
