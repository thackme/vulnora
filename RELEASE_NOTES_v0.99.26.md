# Vulnora v0.99.26 — Advisory refresh integrity

Validate discovered publication and modification timestamps, reject inverted chronology and stale record replacement, report rejected catalog entries separately, and normalize refresh timestamps to UTC. The existing curated records, daily refresh schedule and conservative offline applicability assessment remain unchanged. Discovered advisories are metadata only; no new target testing is added. The 90-day discovery window is not a complete historical catalog.

## Acceptance

Run `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora`, and `go test ./internal/advisory -v -count=1`. Then run `./vulnora.exe advisory-update -force` and inspect `Get-ScheduledTaskInfo -TaskName Vulnora-PHP-AdvisoryRefresh`. Windows acceptance pending. No new catalog data is bundled.
