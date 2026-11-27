# Vulnora v0.99.36.2: Independent severity and requirement review

This release **does not alter any vulnerability finding**, severity, CVE applicability decision or original source byte/hash. It adds an optional independent human review record to `tools/finalacceptance`.

## Review workflow

1. Run the existing final audit (v0.99.36 with BOM hotfix applied).
2. Generate a **blank** template populated with the four unrated finding identities and original source SHA-256 hashes:

   ```powershell
   go run ./tools/finalacceptance -report evidence-consolidated-v09936.json -manifest evidence-consolidated-v09936-manifest.json -root . -init-reviews review-v099362.json
   ```

3. An authorized reviewer fills in each `severity_reviews` entry, either `decision: "rated"` with an evidence-supported `reviewed_severity` (`informational`, `low`, `medium`, `high`, `critical`) **or** `decision: "retain_unrated"`. For both, record their name, date (`YYYY-MM-DD`), rationale, demonstrated effect and impact limitations. These are independent human opinions, not original-source ratings.
4. The C-DAC mentor reviews the five open investigation areas (`R2`, `R3`, `R4`, `R7`, `R8`), the two dependent modules (`M3_patterns`, `M5_exploitability`), and three architectural acceptance questions. Only enter `scoped_acceptance` or `evidence_reviewed` **after** actual approval; include reviewer, review date, rationale, `mentor_approval_reference`, and one exact `evidence_source`/`evidence_sha256` pair from the 42-file manifest. Otherwise retain `pending`.
5. Generate the independent audit:

   ```powershell
   go run ./tools/finalacceptance -report evidence-consolidated-v09936.json -manifest evidence-consolidated-v09936-manifest.json -root . -reviews review-v099362.json -output final-acceptance-v099362.json
   ```

The audit preserves `status: review_required` until a separately authorized release decision is made. `human_review_status: documented_scoped_acceptance` is **not** a claim of full live security coverage or technical verification of the mentor's signoff. If a source hash or finding identity differs, the audit fails closed.

## Explicit remaining limitations

- No worker-state corruption or arbitrary RCE validation is added.
- No additional HTTP, uploads, authentication attempts or exploit chains are performed.
- No source-report severity is rewritten; missing source severities are still listed in the original automated integrity check.
- Approval references are operator-entered attestations, not cryptographic verification of approval. Review them independently before release.
- Production-specific tests and consent/authorization remain required wherever the agreed scope demands them.
