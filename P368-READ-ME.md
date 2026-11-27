# P368 focused functional repair — R3 proof consistency and fresh retrieval

Apply files into the existing Vulnora repository, preserving paths. This is a source patch, not a replacement repository.

Changes:
- Active R3 workflow outcomes now preserve the assessment's `policy_controls_observed`, `retrieval_observed`, or `retrieval_not_observed` status instead of downgrading it to `applicability_observed`.
- Approved retrieval now performs a pre-upload GET baseline, then two inert POST controls, then the post-upload GET. Stale existing marker makes the check inconclusive and prevents upload POSTs.
- Retrieval mode costs FOUR active requests rather than three. Policy-only mode still costs two requests.
- Added tests for fresh observed/missing retrieval, stale marker, independent outcome ledger, and prohibited retrieval URLs.

Validated in this environment: go test ./... -count=1; go vet ./...; Linux CLI build; Windows amd64 cross-build; real PHP local scan (retrieval_observed, 4 active requests, 0 errors).

Windows commands:
  go test ./... -count=1
  go vet ./...
  go build -o vulnora.exe ./cmd/vulnora

For the existing local retrieval fixture, keep the last R3 configuration and scan command. Expected active_requests: 4; detailed and workflow_outcomes: retrieval_observed. If the fixture contains stale evidence from a previous run, the pre-upload check will return inconclusive, rather than falsely confirming a fresh upload.

Scope limits: R3 verification is not evidence of arbitrary file execution. R2 native memory, R4 gadget exploitability, R8 full live lifecycle, Track A/B and 31/31 mentor sign-off are not closed by this patch.
