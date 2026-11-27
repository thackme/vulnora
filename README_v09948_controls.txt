Vulnora v0.99.48 — Controlled XAMPP evidence diagnostics (incremental patch)

Merge vulnora/tools/v09948controls into your existing D:\EST_Test\EST_3\vulnora.

Run in PowerShell from project root:
  go test ./... -count=1
  go vet ./...
  go run ./tools/v09948controls -base http://192.168.28.130 -allow-host 192.168.28.130 -authorize-lab -prior .\v09948-real-assessment.json -timeout 45s -output .\v09948-controls-review.json

Inspect:
  $r = Get-Content .\v09948-controls-review.json -Raw | ConvertFrom-Json
  $r.observations | Format-Table area,name,status,http_status,duration_ms,detail -Wrap
  $r.pending

This tool only uses GET against approved Mutillidae pages. No upload, no command injection, no protected files, no payloads, no deserialization. It diagnoses HTTP 302 upload routing, compares benign responses, checks phpinfo fingerprints, and preserves prior R5/R6 classifications. Evidence is SHA-256 only; output excludes bodies/cookies. v1 status remains review_required.
