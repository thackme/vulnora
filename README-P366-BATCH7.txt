P366 Batch 7A — Fair reflection capacity and independent SQL/reflection coverage

Apply to the existing Vulnora repository that already includes Batches 3–6.
Extract over repository root, overwriting only matching files.

Changed files:
  internal/scanner/scanner.go
  internal/scanner/p366_batch7_reflection_fairness_test.go

Changes:
- Reserve one active request for benign reflection triage only for explicitly
  authorized >=24-active-request scans with discovered eligible GET text inputs.
- SQL comparison assessment no longer suppresses independent reflection triage
  on the same parameter. Actual reflection workflows still suppress duplicates.
- No increase in max-active-requests or global HTTP request ceilings.
- No XSS execution or confirmation; reflections remain potential.

Verified locally:
  go test ./... -count=1  PASS
  go vet ./...           PASS
  go build ./cmd/vulnora PASS

Not yet verified against user's live DVWA or Mutillidae targets.
Session verification still requires explicit -session-verify-url/-session-verify-marker
and a non-secret marker visible only in an authenticated response.

Suggested run: rebuild, then reuse previously approved DVWA command with
-max-active-requests 24 and -output p366-dvwa-batch7.json.

Never include passwords or session cookie values in reports/uploads.
