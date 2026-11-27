Vulnora v0.99.50 — Scan JSON → CVSS + bounded exploitability reporting

Apply: extract to Vulnora repo root, preserving internal/ folders. Rebuild vulnora.exe.

What this changes:
- Adds machine-readable verified_effect and exploitability_status to scan findings only where the already-reviewed bounded DVWA command proof is exactly verified.
- Reports consume these scanner-produced fields rather than requiring presentation-only inference.
- Includes end-to-end tests confirming CVSS published metadata in the refreshed advisory database enters scan JSON and appears in offline report as an advisory reference.
- No new live NVD requests during a scan; update the local catalog with `vulnora.exe advisory-update` when network is available (before scanning). It is bounded, not automatically refreshed during a scan.
- Prior scan JSON files cannot retroactively acquire CVSS data; report regeneration alone cannot create fields absent from an old source JSON.
- Missing CVSS vectors remain Not scored. Published CVSS does not confirm target exploitability.
- Only explicit bounded proof gets a structured verified effect. No generic status promotion or inferred unrestricted compromise.

Windows commands:
  cmd /c "go test ./internal/scanner ./internal/assessment -run TestV09950 -count=1"
  cmd /c "go test ./... -count=1"
  go vet ./...
  go build -o vulnora.exe ./cmd/vulnora

For future current scans:
  .\vulnora.exe advisory-update -advisories intelligence/php-advisories.json
  .\vulnora.exe scan -u <AUTHORIZED_TARGET> -scope path -advisories intelligence/php-advisories.json -output scan.json
  .\vulnora.exe evidence-report -inputs scan.json -output final.json -markdown final.md -html final.html

Advisory update is a separate approved network action, NOT part of target scan.
Run only authorized target scans with relevant workflow approval flags and bounded request budgets.
