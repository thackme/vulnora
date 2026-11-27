# Vulnora v0.8: PHP analysis and evidence groundwork

## Changes
- New reusable Go workflow operations: `php.error_detect`, `php.version_disclosed`, `response.status_is`.
- Workflow declarations may include single `requires` and `provides` capability identifiers. These are **metadata only** in v0.8, not a full prerequisite enforcement or chaining system.
- A verified capability is reported only when the workflow status is `confirmed` and its verification condition passes. This does not imply that all downstream exploitation is possible.
- Workflow findings now include `evidence_records` with matched Go operation names, without copying response bodies or authentication cookies.
- Existing controlled FI workflow declares `controlled_file_read` as its verified capability; this means only retrieval of the explicitly configured lab canary was observed.
- PHP error disclosure rule uses the new `php.error_detect` Go operation.
- Compatible with the existing CLI, `checks/` rules and `-fi-canary`/`-fi-marker` flags.

## Limitations
- No automatic vulnerability chaining, CVE exploit verification, payload generation or LLM integration.
- YAML supports the existing restricted grammar; full YAML syntax is not supported.
- The `requires` field is documented metadata and is not currently enforced. Workflow execution still obeys target scope and HTTP budgets.
- The error detector is heuristic; false negatives and positives remain possible.
- A capability marker represents evidence of a narrow controlled test, not unrestricted access.

## Run on Windows
```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe scan -u http://127.0.0.1:8080/fi/ -scope path -active -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC -output fi-report.json
```

Keep the PHP lab bound to loopback and do not use against systems without permission.
