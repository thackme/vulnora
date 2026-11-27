# Vulnora v0.39: Assessment orchestration and unified chain outcomes

- Added `vulnora plan -workflows DIR [-workflow-ids id1,id2]` to preview workflow metadata offline. No HTTP traffic is sent.
- Added `scan -workflow-ids id1,id2` for exact user-approved workflow selection from an explicit `-workflows` directory. Invalid or missing IDs fail closed before network access.
- Added normalized `assessment_results` entries for verified and blocked cross-vulnerability chains, retaining evidence operations and explicit controlled verification scope. Chains are never counted as separate vulnerabilities.
- Extended URL redaction to nested evidence-record resource URLs, in addition to top-level report URLs.
- Preserved existing active-consent guards, scope enforcement and all v0.38 modules. The selection feature does not imply vulnerability discovery or automatic approval.

## Tests

Run `go test ./...`, `go vet ./...` and `vulnora plan -workflows examples/php-file-read-chain`. New tests verify exact selection, invalid-ID rejection before network access, chain normalization and nested evidence URL redaction.

## Limits

`plan` previews declared workflows rather than proving the requests they will generate; review YAML/JSON before testing. Dependency workflows are not auto-added to a selected ID list. SQL-backed PHP chain integration requires PDO SQLite. No claim is made of arbitrary multi-stage exploitation or real-world application coverage.
