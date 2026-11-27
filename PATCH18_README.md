# Vulnora v0.99.48 Patch 18 — R2 native-state classification

Extract into the existing project root, overwriting `tools/r2review/main.go` and `tools/r2review/main_test.go`; add `tools/r2review/patch18_test.go`. Back up files before extraction.

## Behavior
- Unknown native `worker_isolation_test` and `memory_safety_test` remain `not_assessed`, rather than being implicitly passed/failed.
- Adds valid explicit `not_assessed` and `inconclusive` observations with SHA-256 provenance.
- Keeps previously supported passed/failed classifications for independently supported native evidence. Provenance verifies integrity, not authenticity or adequacy of a test; human review remains required.
- Existing `r2review` report decision remains `review_required`.
- Does not attempt OOM, memory corruption, or exploit payloads.

## Validate
```powershell
go test ./tools/r2review -count=1 -v
go test ./... -count=1
go vet ./...
```

## Re-run reviews
```powershell
go run ./tools/r2review -input C:\test\r2-evidence\r2-input.json -root C:\test\r2-evidence -output r2-xampp-config-review-p18.json
go run ./tools/r2review -input C:\test\r2-evidence\r2-cgi-input.json -root C:\test\r2-evidence -output r2-xampp-cgi-review-p18.json
```

R2 native memory/stale-global acceptance remains open. This is reporting classification, not proof of PHP memory safety.
