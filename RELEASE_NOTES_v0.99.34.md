# Vulnora v0.99.34 — Advisory applicability and risk review

Apply over v0.99.33. Reports retain their existing schema version and classifications.

- Structured source-specific advisory applicability, severity, confidence, unverified conditions and references in `advisory_review`.
- Explicit distinction between unknown applicability, affected-range runtime review and fixed-range vendor review. No new exposure claims.
- `evidence_integrity.risk_review_queue` lists missing severity, effect, impact scope and remediation evidence and required deployment/business impact review. Potential findings require validation; negative controls are not rated.
- Both sections appear in JSON, Markdown and HTML. No networking or new probes during aggregation.
- Regression tests for review decisions and unassigned/provisional risk; releasecheck version bumped.

Native acceptance is pending: run `go run ./tools/releasecheck` on Windows and Linux. The review layer does not establish complete CVE catalog coverage, verify vendor backports, or assign CVSS scores without evidence.
