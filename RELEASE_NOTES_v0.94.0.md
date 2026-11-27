# Vulnora v0.94.0: Controlled Path Traversal Canary and Command-Injection Fixture

## Added
- `verify.traversal_canary`: bounded, explicit read-only GET test of a lab-owned text canary, trying only `../` and `../../` prefixes after verifying the direct canary and absence of the marker from the baseline.
- `generic-path-traversal.yaml`: four-step declarative observation workflow (`for_each: file_parameter`), reuse of existing `-fi-canary` and `-fi-marker` flags; uses existing transport, session, scope and request budget.
- Regression tests for observed and secure simulated endpoints, unowned canary names and baseline reflection.

## Existing command-injection proof
- The project already includes `verify.command_injection_lab` and the reviewed workflow under `examples/php-command-injection/command.json`.
- This proof remains restricted to a *locally controlled* PHP echo fixture on 127.0.0.1 and fixed harmless strings. The scope is intentionally not extended to arbitrary public or real-world endpoints in this release.
- Command injection **generic remote detection is not implemented** by this release. It would require explicit safe-target proof definitions, different shell compatibility and robust false-positive control.

## Limits and interpretation
- The traversal result is an `observed` diagnostic; it is **not proof of arbitrary file access**.
- A web server may normalize relative components, so review the effective routing and the target application response.
- A failed direct-canary prerequisite gives `not_observed`; it **does not** establish a clean target, and may reflect incorrect lab setup.
- No access to `/etc/passwd`, Windows system files, private credentials, or unbounded file paths is attempted.
- The test requires `-active`, an intentionally placed canary file, and an explicit allowlisted workflow; the canary path is strictly relative and traversal-free.

## Example Windows invocation
```powershell
.\vulnora.exe scan `
  -u "http://127.0.0.1:8080/view.php?file=readme.txt" `
  -scope path `
  -max-pages 1 `
  -max-requests 12 `
  -workflows .\workflows `
  -workflow-ids generic-path-traversal `
  -fi-canary "canary.txt" `
  -fi-marker "VULNORA_OWNED_FILE_MARKER_094" `
  -active `
  -auto-probes=false `
  -output .\traversal-v094.json
```

The canary value must be present in a harmless **lab-owned file** resolvable by the endpoint's normal file parameter for prerequisite verification. The endpoint is an illustrative target, not supplied in this package. Observe only if the application unexpectedly resolves a relative parent path to that same canary.

## Verification
`go test ./...`, `go vet ./...`, Windows AMD64 build and ZIP validation.
