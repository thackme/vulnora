# Vulnora v0.99.36.1: Windows JSON BOM compatibility hotfix

## Root cause
Windows PowerShell 5.1 may produce UTF-8 JSON with a leading BOM (`EF BB BF`) in the consolidation manifest. Go `encoding/json` rejects that byte sequence before the first `{`.

## Fix
The final acceptance tool strips only an initial UTF-8 BOM before decoding report and manifest JSON. This does not modify evidence inputs, source hashes, original files, or output classification.

## Updated files
- `tools/finalacceptance/main.go`
- `tools/finalacceptance/main_test.go`

## Retest
From project root in Windows PowerShell:

```powershell
go test ./tools/finalacceptance -v -count=1
go run ./tools/finalacceptance -report evidence-consolidated-v09936.json -manifest evidence-consolidated-v09936-manifest.json -root . -output final-acceptance-v09936.json
$r = Get-Content .\final-acceptance-v09936.json -Raw | ConvertFrom-Json
$r.status
$r.automated_checks | Format-Table id,status,detail -Wrap
$r.outstanding_acceptance
```

Expected audit: `status=review_required` with no failed automated checks (unless there is a separate evidence integrity discrepancy). This is not an approval of the remaining C-DAC acceptance items.

If desired, rerun `./Validate-VulnoraFinal-v09936.ps1` after confirming the direct audit passes.
