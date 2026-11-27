# Vulnora v0.99.33 — Offline selection and dependency review

The existing report-only composition output now accounts for every inventory input, including inputs without compatible templates. Selection decisions distinguish candidate review, explicit approval required and manual review. Same-binding comparison/header observations receive review-only relationship entries. This does not alter execution order, generate new executable workflows, authorize testing, or automate exploitation. No network requests are made by the report-only command.

Run `go run ./tools/releasecheck` on Windows and Kali. Use the existing matching inventory and request template bundle (from the same authorized discovery snapshot):

```powershell
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe request-compose -inventory inventory-v073.json -templates templates-v073.json -baseline hello -changed world -out-dir review-v09933 -report-only
Get-Content .\review-v09933\compatibility_report.json
```

Use a fresh directory; substitute current matching filenames if needed. Check that `selection_review.rows` includes every inventory input, including skipped or unsupported inputs, and that dependency rows are `review_only`. Review-only output contains no executable plan. Test coverage includes missing contracts, manual review and explicit approval. Earlier bounded workflow execution tests remain unchanged. General dynamic exploit chaining is not established by this release.
