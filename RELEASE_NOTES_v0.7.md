# Vulnora v0.7: Workflow-Driven Controlled Verification

This release extends the Go workflow operation registry while retaining the CLI and scanner interfaces.

## New reusable Go operations

- `http.parameter_replace`: construct a URL with a single replaced query parameter from a baseline HTTP response; no network request occurs in this operation.
- `response.compare`: compare baseline and probe response status/body.
- `verify.canary`: confirm that a specified marker occurs in the successful probe response but not in the baseline.
- `http.get`: now accepts an optional `input` referencing a URL created by a prior operation.

## Workflow iteration

The new `for_each: file_parameter` option runs an approved workflow for discovered safe GET file-name parameters. It accepts only an explicit canary path and marker provided by `-fi-canary` and `-fi-marker` with `-active` enabled. It reuses the crawler's scope-limited HTTP client and 20-request active probe budget. The shipped `workflows/fi-canary.yaml` demonstrates detection plus controlled verification entirely within a YAML sequence. If the workflow is present, the old hardcoded FI probe is not run; a custom workflow with no FI workflow is still supported by the legacy path.

## Tested

- Existing package tests.
- Vulnerable and secure simulated HTTP endpoints: one unique confirmed finding for the vulnerable endpoint and zero FI findings for the secure endpoint.
- Cross-compilation to a Windows amd64 executable.

## Limitations

- YAML support remains a deliberately limited subset (no nested maps/sequences beyond steps/result, no aliases).
- `for_each` currently supports only `file_parameter`. More generalized parameter iteration is a future task.
- Not a broad exploit framework: tests do not access sensitive files, exploit code execution, or chain vulnerabilities.
- No machine-readable preconditions/capability graph yet.
- Custom workflows are trusted configuration files: review before using. Scope restrictions apply to every outbound request.
- Workflow skips may be shown when a workflow requires active options not supplied.
- Scan only targets you own or are explicitly authorized to test. Never expose the bundled vulnerable lab publicly.
