# Vulnora v0.9: Assessment State and Dependency Management

## Changes
- Adds `internal/assessment` for in-memory, current-scan-only capability records.
- Orders workflow definitions by `provides` / `requires` dependencies (deterministic topological ordering).
- Records missing capabilities as skipped workflows with a reason; no network call is sent for those workflows.
- Rejects self-dependent workflows, dependency cycles, and ambiguous duplicate providers.
- Requires capability-producing workflows to be confirmed by a final `verify.*` operation; matching a PHP header is **not** verification of file access.
- Includes `verified_capabilities` in JSON reports with source workflow, URL, optional parameter, and evidence operation names.
- Preserves existing nine Go operations, YAML identifiers, CLI, and bundled workflows.
- Adds tests for positive and negative dependency execution, registry validation, cycles, duplicate providers, and unverified grants.

## Limitations
- State is transient, scoped to one scan. No cross-target or cross-scan privilege assumptions.
- The capability vocabulary is limited; `controlled_file_read` means only the test canary was returned.
- Dependencies currently accept one capability name per `requires` and `provides` field.
- Dependency execution is sequential, not autonomous exploit-chain planning.
- Evidence records are coarse; detailed artifact attribution is still future work.
- Existing per-package `register.go` files remain; splitting implementation by operation is not part of this milestone.

## Reproduce locally

```powershell
php -S 127.0.0.1:8080 -t lab
```

Run from a second terminal:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/fi/ `
  -scope path -active -fi-canary canary.txt `
  -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -output fi-report.json
```

The JSON should contain `verified_capabilities` with `controlled_file_read` if the local lab is vulnerable as supplied. Use `-workflows examples/dependencies` to demonstrate a dependent *passive observation* that executes only after verification. See the example README.
