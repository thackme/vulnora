# Vulnora v0.46: Portable Binding Diagnostics and Coverage Correctness

This release extends v0.45 without introducing new exploit techniques.

## Changes

1. Canonical per-parameter coverage: profile coverage treats a GET form action and the same endpoint with a default query string as one `(workflow, method, endpoint, parameter)` input. Full crawled URLs remain available elsewhere in the report. If duplicate records conflict, confirmed evidence is retained over weaker outcomes and inconclusive evaluations are not overwritten by no-match results.
2. New `profile.binding_diagnostics`: outcome and explanation for each explicitly mapped input, with no submitted parameter values, tokens, or response bodies.
3. Stronger offline configuration checks: safe parameter identifiers and strict HTTP(S) target URL parsing, rejecting target URLs with userinfo. The `plan` command indicates that mapping validation was completed without network requests.
4. All existing v0.45 test workflows, explicit active approval, localhost restrictions and negative-result semantics remain intact.

## Validation

- `go test ./...`: passed, including duplicate, inconsistent-result, missing-binding and invalid-identifier tests.
- `go vet ./...`: passed.
- `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build`: passed.
- PHP localhost smoke test of `php-lab-portable-binding-example`: one canonical file-read coverage row; SQL fixture correctly marked inconclusive because the build environment lacks PDO SQLite.
- SQLite-backed Windows integration and user-specific profile adaptations: pending Windows validation.

## Scope limitations

Configuration applicability is not a vulnerability confirmation. `no_match` means a selected test did not verify a vulnerability; `inconclusive` means execution or prerequisites prevented a complete assessment. This version does not enable automatic arbitrary-target exploitation.
