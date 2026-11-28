# Adding new Vulnora checks

1. Place a JSON, YAML or YML definition under `workflows/`.
2. Reuse an existing `use` operator from `internal/operations/*/register.go`.
3. If a new operator is required, implement it under the appropriate `internal/operations/<family>/` package, register it, and ensure the family is loaded by `internal/operations/registry.go`.
4. Use the existing workflow contract (`id`, `kind`, `for_each`, `steps`, `save_as`, `result`) and keep observed-only evidence separate from confirmed vulnerabilities.
5. Add Go tests for positive and negative cases, inapplicable targets, insufficient budgets, authorization refusals, and secret-free reporting.
6. Run `go test ./...`, build `cmd/vulnora`, and scan only a controlled lab.
7. Run the scanner without `-workflow-ids` to verify automatic workflow discovery.

For non-GET behavior, new authentication flows, uploads or privileged probes, follow the scanner's explicit approval and request-budget policies. Merely adding a YAML/JSON file does not grant permission to run those effects.
