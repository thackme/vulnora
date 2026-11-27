# P389 M5/P08 — uploaded real scan evidence acceptance

Based on the attached `p389-fixed-results/p387-scan.json` (9 findings, 8 confirmed, 1 potential).

## Repair
- `internal/assessment/report_matrix.go`: explicit bounded-effect evidence from controlled PHP upload execution and cross-account authorization is labeled `Bounded effect verified`, consistent with the two already supported disclosure categories.
- Preserve `exploitability_status=not_established` for broader/unrestricted exploitation; do not promote version/CVE applicability to confirmed exploitation.
- `internal/assessment/p389_m5_p08_uploaded_acceptance_test.go`: focused regression on lab effect labels and potential fail-closed classification.

The report originally uploaded was generated before the review queue change; regeneration from the *existing scan* resolves the stale `effect_evidence` flags without any new HTTP requests.

## Apply
Extract to Vulnora project root, preserving directories.

```powershell
go test ./internal/assessment -count=1
go run ./cmd/vulnora evidence-report -inputs p389-fixed-results/p387-scan.json -output p389-m5-p08-final-report.json -markdown p389-m5-p08-final-report.md
```

## Acceptance verified locally
- 8 confirmed, 1 potential; 9 negative controls; 56 derived observations.
- Confirmed:1,2,7,8 = `Bounded effect verified`; broader `not_established`.
- Confirmed:3–6 remain source-described bounded effects.
- No duplicate `effect_evidence` review for any confirmed bounded effect.
- Potential technology disclosure remains unconfirmed, no verified effect.
- Conditional CVSS v3.1 4.3 scores (phpinfo, diagnostic path) remain explicitly hypothetical, with assumed metrics.
- `go test ./internal/assessment -count=1` passed.

No scanner or PHP Docker tests were rerun. Deployment/business impact and hypothetical CVSS assumptions still require real-context review; these are not silently marked accepted.
