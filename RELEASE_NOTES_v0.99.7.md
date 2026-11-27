# Vulnora v0.99.7 — Final release readiness

- Opt-in Windows daily metadata refresh registration, status and removal. Runs only under the current interactive account; cache policy remains 24 hours.
- Passive runtime prerequisite review from disclosed SAPI; no additional network requests or runtime exploit validation.
- Preserve structured source authorization outcomes without promoting observations to confirmed vulnerabilities.
- Legacy secure-upload report explicitly classified inconclusive when no category-specific outcome was retained.
- C-DAC traceability and release gates updated. Historical evidence is not modified.

## Windows acceptance

Extract over v0.99.6, preserving reports and the existing advisory database. Run `go test ./... -count=1`, `go vet ./...`, and `go build -o vulnora.exe ./cmd/vulnora`.

Run `./vulnora.exe advisory-update -force`, then `./Register-VulnoraAdvisoryRefresh.ps1 -Action Install` and `./Register-VulnoraAdvisoryRefresh.ps1 -Action Status`. To verify a real scheduled run, use `Start-ScheduledTask -TaskName Vulnora-PHP-AdvisoryRefresh`, wait until it finishes, and check Status again. A cache hit is expected after a fresh successful refresh. Removal is opt-in using `-Action Remove`. No scheduler is installed automatically by extraction.

Run `./Consolidate-VulnoraEvidence-v0996.ps1 -OutputPrefix evidence-consolidated-v0997` (without AllowMissing for final acceptance). For the previously supplied 34 reports, expect 10 confirmed, 4 potential, 11 negative controls and 41 observations; the added observation is inconclusive secure-upload legacy coverage. Re-export PDF from the HTML and check readability.

No claim of complete C-DAC coverage: runtime exploitability, true traversal boundary crossing and executable upload conditions remain unverified.
