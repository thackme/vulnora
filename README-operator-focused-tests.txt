Vulnora v0.99.48 operator-focused verification (2026-11-26)

Extract the four files into the Vulnora repository, preserving directory structure.
Run from the repo root:
  go test ./internal/operations/... ./internal/workflow/... ./internal/scanner/... -count=1 -coverpkg=./internal/operations/... -coverprofile=operator-coverage.out
  go tool cover -func=operator-coverage.out | Select-Object -Last 1
  go vet ./internal/operations/... ./internal/workflow/... ./internal/scanner/...

Linux test result: all packages passed; 80.6% operator statement coverage across operator, workflow and scanner packages; go vet passed.
Tests added: PHP error/version/phpinfo positive and negative; advisory applicability must never indicate exploitation; upload proof positive/negative and invalid marker; R8 generic operator remains fail-closed.
No production code changed. 80.6% != exhaustive branch or runtime test coverage. Every registered operation has nonzero statement coverage in the combined test run, but comprehensive edge-case behavior is not proven. Historical workflow 23/23 remains a separate measure.
