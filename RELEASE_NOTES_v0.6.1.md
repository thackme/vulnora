# Vulnora v0.6.1: Scanner Accuracy Corrections

## Changes

1. Cross-format deduplication for known PHP disclosure findings (`php-version-header`/`php-header-workflow`, and `phpinfo-exposed`/`phpinfo-workflow`/`phpinfo-verified`). Findings retain the strongest status and supplementary evidence.
2. Workflows whose `http.get` steps resolve outside scan scope are skipped with a reason instead of marking the scan partial.
3. `./` workflow paths resolve relative to the configured target directory. `/` paths resolve relative to the server origin.
4. Actual outgoing HTTP requests, including redirected requests, are counted through an HTTP transport wrapper; cached response reads are not counted as network requests.
5. The CLI and report now show `workflows_executed`, `workflows_skipped` and `skipped_workflows` details.
6. Added regression tests for cross-format duplicates, target-relative paths, scope skips and redirect counting.

## Limitations

- Rule IDs are explicitly mapped to semantic categories for a few existing checks, not inferred automatically.
- Multi-step exploit verification and FI-as-YAML are not implemented yet.
- `active_requests` is a probe-attempt counter; `requests_total` counts actual HTTP dispatches. They are not additive.
- Only the restricted YAML syntax documented in v0.6 is supported.
- No repository push has been performed.
