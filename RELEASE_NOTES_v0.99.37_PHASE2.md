# Vulnora v0.99.37 Phase 2 — Opt-in bounded conditional execution

Incremental update. Core release version and existing 42-source evidence are unchanged.

## Scope

- New opt-in `-conditional` flag on existing `vulnora request-workflow` command.
- `when: observed` and `when: not_observed` predicates are valid only on steps whose `depends_on` references an earlier, same-form, same-endpoint, same-parameter, same-page `response.compare` step.
- `observed` means the prior comparison recorded a verified input-dependent difference (`comparison_observed`, `behavior_observed`).
- `not_observed` requires the explicit stable `no_difference_observed` outcome; missing or failed evidence **never** qualifies.
- Dependent branches that are not supported are skipped without sending requests. `skipped_steps` records their IDs. A completed workflow with skips reports `completed_with_skips`.
- Existing `request-workflow` behavior without `-conditional` remains fail-stop, and rejects new `when` predicates to avoid silent misinterpretation.
- Preflight still checks authorization, exact private-literal target, form binding, operation allowlist, harmless parameter values, and conservative **worst-case** request budgets before execution.
- Registered operations remain only `response.compare` and `response.header_observe`. This is *not* arbitrary exploit chaining or confirmed vulnerability testing.

## Windows commands

After applying the patch over an existing Vulnora source tree that already contains v0.99.37 Phase 1:

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
```

For a previously reviewed candidate workflow, change the appropriate dependent step in its YAML/JSON to include `depends_on: input_01_compare` and `when: observed` (and ensure same-form binding and adequate request budget). The following **offline preflight** sends no requests:

```powershell
.\vulnora.exe request-workflow -config .\candidate-v082\candidate_workflow.yaml -plan
```

Only on your own approved private test lab and only after explicitly reviewing the workflow and endpoints:

```powershell
.\vulnora.exe request-workflow -config .\candidate-v082\candidate_workflow.yaml -conditional -authorize-lab -active -output conditional-v09937.json
```

The `-conditional` flag does not itself grant authorization. Do not run the active test on third-party websites.

## Validation

Linux: `go test ./... -count=1`, `go vet ./...`, Windows AMD64 cross-build, and local HTTP fixture tests for positive, negative, unauthorized, cross-form and budget rejection. Native Windows and Kali verification remain to be run.

## Remaining scope

Automatic discovery-to-selection-to-execution approval is **not** automatic, and general-purpose runtime exploit chains remain unimplemented. R2/R3/R4/R7/R8 and mentor acceptance remain open.
