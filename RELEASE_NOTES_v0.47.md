# Vulnora v0.47: Offline Assessment Readiness and Report Consistency

## Changes

1. New `vulnora readiness -profile FILE` offline command. Optionally provide `-u URL` to validate the approved host and `-active -fi-canary ... -fi-marker ...` to check approval and file-read prerequisites without sending any HTTP requests. Outcomes: `needs_approval`, `needs_canary`, or `configured_unverified`. Configuration readiness never claims the endpoint, PHP driver, or vulnerability has been verified.
2. Canonical top-level `parameter_assessments` for profile scans, using `(workflow ID, method, endpoint without query, parameter)` as the deduplication key. Existing `profile.parameter_coverage` uses the same logical identity, preventing contradictory counts. Original crawled URLs remain intact.
3. Duplicate outcome precedence retains confirmed evidence and inconclusive results over weaker no-match values. GET and POST remain separate identities.
4. Existing active-approval, loopback-target restrictions, fixed lab verification, evidence provenance, redaction, and negative-outcome semantics preserved. No new offensive operations are added.

## Validation

- `go test ./...`, `go vet ./...`: passed.
- Windows cross-compile: `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o release/vulnora.exe ./cmd/vulnora`: passed.
- Offline readiness command with supplied local lab target: passed (no HTTP requests).
- PHP localhost smoke test: file-read confirmed; both report parameter arrays contain two canonical logical inputs; SQL `inconclusive` because environment lacks PDO SQLite.
- PDO SQLite-backed PHP verification still requires Windows lab validation.

## Cautions

`configured_unverified` is not a successful vulnerability test or proof of endpoint availability. Inability to perform a test is `inconclusive`, not evidence of security. Profiles remain restricted to approved localhost scenarios in this release.
