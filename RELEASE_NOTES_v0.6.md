# Vulnora v0.6: Workflow Foundation

This release adds a first working, restricted YAML/JSON workflow interpreter **on top of** the existing v0.5 Go scanner.

## Implemented
- Go operation registry: `http.get`, `response.header_contains`, `response.body_contains`.
- Ordered workflow execution, saved intermediate results, and explicit result conditions.
- External YAML and JSON workflows in `workflows/` (without recompilation for these supported operations).
- Strict workflow validation (unknown operations and unsafe request paths rejected).
- Workflow HTTP requests use the existing scoped, session-aware Go client.
- Existing v0.5 FI canary, crawl, authentication cookies, and legacy JSON checks retained.
- Finding deduplication by rule ID, normalized endpoint path, and parameter.
- `workflow_requests` reporting counter for newly requested workflow URLs; cached workflow fetches do not increase it.
- Automated positive and negative validation tests and a Windows amd64 build.

## Current limitations
- The YAML reader implements a documented **small subset** only; it is not a general YAML parser. Supported fields are scalar key/value pairs, a `steps:` list and a `result:` block. Do not use anchors, nested maps, multiline scalar blocks or advanced syntax.
- Workflow operations currently only inspect headers/body of GET responses; workflow-defined FI canary verification and chain state are **not yet migrated**. FI canary continues to run in the existing Go scanner when explicitly enabled.
- YAML workflows cannot run arbitrary Go, shell or native code. New operation types require implementation and registration in Go.
- A workflow's result status can be `potential` or `confirmed`, but authors must justify confirmation by a robust verification operation. The shipped examples conservatively use `potential`.
- `requests_total` is the number of unique HTTP requests actually sent by the scanner's shared fetcher; cached URLs and repeated checks are not counted again. HTTP redirects may involve additional wire requests.
- Built-in FI checks use controlled canary files, not arbitrary-file exfiltration or code execution.
- This release does not implement LLM planning, CVE coverage, generic multi-step exploitation or vulnerability chaining.
- Workflows use origin-relative paths; with `-scope path`, workflows outside that directory will not execute.

## Commands (PowerShell)
```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -output report.json
.\vulnora.exe scan -u http://127.0.0.1:8080/fi/ -scope path -active -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC -output fi-report.json
```

Use `-workflows workflows` to load the default workflow pack, and `-workflows <folder>` to load another folder. The `-rules` argument still controls the legacy JSON check directory.
