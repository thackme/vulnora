# Vulnora v0.51: Offline target-independent GET binding discovery and explicit profile rebinding

## Purpose

Move toward using the same registered Go verification workflows with different authorized PHP endpoint names and parameters. v0.51 does **not** infer vulnerability semantics or automatically launch new tests. The new `binding-map` command works from a *completed* scanner JSON report, with no network calls.

## Additions

- `binding-map -profile FILE -report REPORT.json [-output candidates.json]` gathers canonical in-scope GET inputs from discovered URLs and GET forms, and deduplicates inputs seen in both places.
- Candidate input names matching the existing binding appear first, but are not automatically accepted as equivalent or vulnerable.
- `binding-map ... -selections selected.json -output-profile profiles/rebound.json` requires one explicit endpoint and parameter selection for **each** workflow. Selections must exactly match previously discovered in-scope inputs.
- Generated profile retains existing allowed hosts, operation definitions, workflow IDs, and bounded SQL controls; rebindings are labeled `low` confidence with a manual-review warning.
- Absolute/encoded paths, out-of-scope or cross-origin candidates, POST-only fields, malformed names and duplicate assignments are rejected or excluded.
- The generator rebases workflow directory references relative to the output profile, and reloads the generated profile to check validity before reporting success.

## Test sequence (PowerShell)

Start `php -S 127.0.0.1:8080 -t lab` in another window.

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/verification/ -scope path -auto-probes=false -output discovery.json
.\vulnora.exe binding-map -profile profiles/php-lab-portable-binding-example.json -report discovery.json -output binding-candidates.json
```

Review `binding-candidates.json`. Create `binding-selections.json`:

```json
[
  {"workflow_id":"mapped-approved-fi-canary","endpoint":"http://127.0.0.1:8080/verification/fi/","parameter":"page"},
  {"workflow_id":"mapped-approved-sql-boolean","endpoint":"http://127.0.0.1:8080/verification/sql.php","parameter":"item"}
]
```

```powershell
.\vulnora.exe binding-map -profile profiles/php-lab-portable-binding-example.json -report discovery.json -selections binding-selections.json -output-profile profiles/php-rebound.json
.\vulnora.exe plan -profile profiles/php-rebound.json
```

Do not perform an active scan on a rebound profile without reviewing endpoint behavior, input safety, negative controls and explicit authorization. Discovery of a field named `item` does not establish that it uses SQL or that the provided SQL marker/reference values are valid.

## Limitations and next focus

- Supported: manually selected discovered GET inputs only; no POST binding, session-aware mapping or automatic semantic compatibility checks.
- Localhost profiles remain loopback-only. This milestone does not authorize internet targets.
- No LLM integration and no changes to exploitability verification semantics.
- The next milestone should cover method-aware binding and authorized stateful form handling with CSRF support, followed by independent PHP application validation.

## Testing

Go tests, `go vet`, Windows cross-compilation and a real PHP discovery-to-profile-generation smoke test passed. Independently developed applications remain unvalidated.
