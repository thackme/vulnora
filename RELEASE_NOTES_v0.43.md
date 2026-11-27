# Vulnora v0.43: Approved Mapped Vulnerability Verification

- New localhost-only profiles map discovered `page` and `item` GET inputs to two existing canary/boolean verification operations.
- The file-read workflow requires `-fi-canary`, `-fi-marker`, and `-active`.
- The SQL workflow verifies four fixed read-only inputs, not generic arbitrary SQL injection.
- Missing matching endpoints receive `not_applicable`; applicable secure endpoints receive `no_match`.
- Discovery-filtered `file_parameter` workflows now constrain the actual candidate, not only discovery eligibility.
- Generated benign probe markers are redacted from URL collections.
- Required PDO SQLite extension for the SQL fixtures.
- This is still expressly local-fixture-only and not an arbitrary website exploitation scanner.

## Validation boundaries

- Full Go test suite, `go vet`, Windows cross-build and ZIP integrity verified.
- Mock-HTTP integration covers vulnerable and secure behavior for both checks, plus no-match discovery.
- Actual PHP file-read fixture verified; the local container lacks `pdo_sqlite`, so real PHP SQL verification is pending on Windows.
- A missing PDO SQLite extension now produces `inconclusive`, not a negative SQL finding.
- Profile scans remain loopback-only and explicitly require `-active`; FI also requires `-fi-canary` and `-fi-marker`.
