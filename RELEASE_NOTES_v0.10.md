# Vulnora v0.10: Expanded Operations and Body-Free Evidence

## Release scope

Builds on the v0.9 capability/dependency engine without changing CLI flags or the names of existing operations and workflows.

### Reusable operations: 14 total

New in v0.10:
- `http.parameter_remove`: remove a named GET parameter from an existing response URL or derived URL. Existing `http.parameter_replace` now also accepts a derived URL as its input.
- `response.body_not_contains`: check absence of case-insensitive literal text in a successful response.
- `response.header_exists`: check existence of a header (case-insensitive name).
- `response.content_type_is`: match an HTTP `Content-Type` MIME type ignoring parameters such as `charset`.
- `php.info_page_detect`: heuristic check for phpinfo markers; never grants a capability.

Existing operation implementations are split into individual, category-focused Go files. Each category retains `register.go`, and `internal/operations/registry.go` assembles the registry.

### Evidence

Successful `response.compare` and `verify.canary` steps now save the two HTTP status codes and full SHA-256 digests of each response body in `evidence_records`. This is response fingerprint metadata, not raw HTTP traffic, proof of server-file access, or a guarantee of secret-free reports. The existing `evidence` summary and target URLs still need privacy review before sharing reports (query strings may contain sensitive values). Raw response bodies, cookies and headers are not included in these new fingerprint fields.

### Validation

Automated tests cover positive and negative parameter operations, content checks, PHP signature checks, body-free evidence metadata, marker-in-baseline rejection, workflow dependencies and existing scanner behavior. Run `go test ./...` locally.

### Known limitations

- `php.info_page_detect` is a heuristic, not a strong positive identity check or exploitability confirmation.
- `response.body_not_contains` does not prove a vulnerability; only explicitly verified workflows can grant capabilities.
- No browser runtime, SQL driver, POST execution, exploit chaining or LLM generation is implemented.
- Workflow fields use intentionally restricted YAML/JSON syntax; the 16-step limit still applies.
- The new evidence digests cannot be reversed to reproduce a response and do not replace human validation.
- Request counters overlap by category; do not sum them.

No GitHub push was performed.
- The optional `examples/analysis/phpinfo-signature.yaml` may describe the same exposure as an existing legacy phpinfo JSON rule. Semantic deduplication is still rule-ID-specific, so this example may produce overlapping potential findings when legacy checks are enabled.

### Local fixture smoke test

The bundled PHP built-in server was exercised on localhost using the FI workflow and optional phpinfo signature. Both behaved as expected, with one verified controlled-file capability for the FI fixture and a potential phpinfo finding for the phpinfo fixture. Test environment PHP version differs from your Windows installation.
