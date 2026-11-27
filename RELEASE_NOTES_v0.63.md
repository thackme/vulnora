# Vulnora v0.63: Registered Semantic SQL Evidence Operation

## What changed

- Registered `verify.sql_semantic_controls` in the reusable Go operation registry. It operates on **four previously collected** HTTP GET responses, ordered by workflow references: known (`reference_proof`), true (`input`), false (`baseline`), and missing (`tested_proof`). It does **not** make HTTP requests itself.
- The operation uses the same bounded RE2 record extractor and semantic comparator introduced in v0.61. Its workflow `value` is a bounded extraction regex with capture groups, and `parameter` selects the controlled GET input. A check passes only when known/true have equal nonempty extracted record sets and false/missing are both empty.
- Added evidence fields `semantic_record_counts`, `semantic_record_digests`, `semantic_controls_verified`, without storing response bodies, cookies, or submitted values in those fields.
- The operation can only create workflow `kind: observation` with `result.status: observed`; it cannot directly confirm SQL injection or grant a verified capability.
- Checks all four response statuses, GET methods, same endpoint, single distinct query parameter values and bounded 1 MiB response bodies. Rejects obvious login pages, redirects resulting in a different endpoint, and missing control inputs. Redirects within the exact same endpoint still need transport-level evaluation by the caller.
- Corrected scanner's ordinary workflow GET response adapter to tag its HTTP method as `GET`. Other workflow logic remains unchanged.
- Added `examples/semantic-sql-observation/controlled-semantic-sql.json` for the **local approved PHP lab**, with four fixed numeric controls.

## Boundaries

- This is **workflow-operation integration of the semantic evaluator**, not yet full integration of the authenticated `auth-sql-check` flow into the general `scan` execution path. The new example uses a loopback test fixture. The user-provided v0.62 DVWA verification remains a separately implemented command, and no v0.63 DVWA validation has occurred.
- Not a broad SQL injection detection mechanism. The sample extraction regex is specific to the fixture's stable marker, and uses the numeric strategy only. For independent apps, an assessor must configure suitable extraction patterns and verify context, controls, request scope and authentication.
- Does not automatically execute v0.62's SQL strategy catalog inside the ordinary declarative workflow. Future releases should expose audited fixed strategies and authenticated session prerequisites through Go operations rather than arbitrary generated payloads.
- A failed control relationship produces no finding from this demonstration workflow; it is **not evidence of security**.

## Windows lab test

1. Start `php -S 127.0.0.1:8080 -t lab` in a separate terminal. The PHP PDO SQLite driver is required for the SQL fixture.
2. `vulnora.exe plan -workflows examples/semantic-sql-observation`
3. `vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -auto-probes=false -workflows examples/semantic-sql-observation -workflow-ids controlled-sql-semantic-observation -output semantic-workflow-report.json`

Expected when PDO SQLite is available: 1 observation, 0 vulnerability findings, evidence counts `[1,1,0,0]`. The fixture may be inconclusive or fail validation when PDO SQLite is unavailable.

## Local development validation

- `go test ./...`: passed
- `go vet ./...`: passed
- Windows amd64 cross-build: passed
- `plan` of packaged workflow: passed
- End-to-end HTTP mock server scan: 1 observation, 0 findings, 0 errors, semantic counts `[1,1,0,0]`
