# Vulnora v0.99.32 — Data and identity policy assessment

Adds fixed CLI controls for strict typed data schemas, scalar type boundaries, resource ownership, role checks and revoked contexts. Existing deserialization and session diagnostics remain separate. No new remote probes or arbitrary object execution. Results are observations, not vulnerability confirmations or remote negatives.

Run on Windows:

```powershell
go run ./tools/releasecheck
$env:Path += ';C:\php'
cmd /c "php tools\runtime-identity-data-review.php > runtime-identity-data-v09932.json"
Get-Content runtime-identity-data-v09932.json
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs "deser-vulnerable-v086.json,deser-secure-v086.json,loose-vulnerable-v086.json,loose-secure-v086.json,runtime-data-v09921.json,runtime-session-v09922.json,authorization-decision-report.json,runtime-identity-data-v09932.json" -output evidence-identity-data-v09932.json -markdown evidence-identity-data-v09932.md -html evidence-identity-data-v09932.html
```

On Kali, use `go run ./tools/releasecheck` and `php tools/runtime-identity-data-review.php > runtime-identity-data-v09932.json`. Expect five observed review rows. An inconclusive row must not be counted as passed.

R4: review actual application input decoding, explicit positive and negative controls, and application trust boundaries. R8: review verified identities, HTTP session expiry/logout, role/ownership enforcement and actual cookie settings. Synthetic controls do not establish remote policy behavior; historical inconclusive controls remain inconclusive. No claim of universal deserialization or authorization coverage.
