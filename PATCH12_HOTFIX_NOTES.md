# Patch 12 hotfix — Mutillidae security toggle statistics

Apply on top of Patch 12. This ZIP changes only:
- `internal/scanner/scanner.go`: count verified Mutillidae security-toggle requests under `stats.prerequisite_posts` in addition to `stats.active_requests`.
- `internal/scanner/v09948_mutillidae_security_test.go`: assert two prerequisite toggles rather than assuming all active requests in a scan are toggles.

Why: the original test failed when unrelated scanner operations raised `active_requests` to 4, even though `mutillidae_security.toggles` was 2.

Validation in the project source: `go test ./... -count=1` and `go vet ./...` passed. No live Mutillidae validation was performed for this hotfix.

Run:
````powershell
go test ./... -count=1
go vet ./...
````

Then rerun the Patch 12 security-only scan (without `VULNORA_R3_UPLOAD_APPROVED`), inspecting `mutillidae_security` and `stats.prerequisite_posts`.
