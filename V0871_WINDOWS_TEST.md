# Windows validation: v0.87.1

Run in PowerShell from the extracted Vulnora directory. Copy the 12 original v0.85/v0.86 JSON reports here, or use absolute paths. Nothing in evidence-report sends HTTP requests.

```powershell
.\vulnora.exe evidence-report `
  -inputs ".\dvwa-low-v085.json,.\dvwa-high-v085.json,.\dvwa-xss-low-v086.json,.\dvwa-xss-high-v086.json,.\dvwa-fi-low-v086.json,.\dvwa-fi-high-v086.json,.\command-vulnerable-v086.json,.\command-secure-v086.json,.\loose-vulnerable-v086.json,.\loose-secure-v086.json,.\deser-vulnerable-v086.json,.\deser-secure-v086.json" `
  -output .\unified-evidence-v0871.json `
  -markdown .\unified-evidence-v0871.md

Get-Content .\unified-evidence-v0871.json
Get-Content .\unified-evidence-v0871.md
```

Expected with your same original reports: `sources=12`, `confirmed_findings=6`, `potential_findings=2` (each with 6 source references), `negative_controls=6` (DVWA SQL High, XSS High, FI High, command/loose/deser secure fixtures), `manual_evidence=0` unless you explicitly provide a manual file.

Optional manual XSS submission: edit `examples/manual_xss_operator_v0871.json` to use the actual local screenshot path and your locally verified result, then add `-manual-xss .\examples\manual_xss_operator_v0871.json`. This is an operator-attested reference only, not automated browser execution. The aggregator does not independently inspect or authenticate screenshots.
