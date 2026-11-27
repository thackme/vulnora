# Vulnora v0.50: Retrospective execution traceability

## New

- `assessment-reconcile -plan plan.json -report report.json [-output trace.json]`: offline reconciliation of a saved v0.49 assessment plan with a completed, profile-based scan report.
- Report per-workflow planned decision, observed matching parameter assessment, verification outcome, and plan deviations.
- Reject mismatched profile IDs, mismatched target URLs, duplicate workflow IDs, and unexpected workflow IDs in the scan coverage.
- Require the same endpoint and parameter for an evidence-backed input result. A finding on an unrelated field is not counted as confirmation.
- Reports include totals for confirmed, observed, inconclusive, no-match, not-assessed, and plan deviations.

## Boundaries

- This is a retrospective, local JSON comparison; it does not execute the plan, send HTTP traffic, or authorize a scan.
- Planning status is not proof of vulnerability; `no_match` does not establish the application is secure.
- This release does not make hardcoded laboratory workflows portable to arbitrary PHP applications. Cross-application workflow adaptation and independent application tests remain planned.
- The reconciliation does not establish cryptographic authenticity of input JSON; handle reports as trusted local artifacts.

## Windows quick start

```powershell
.\vulnora.exe assessment-plan -profile profiles/php-lab-portable-binding-example.json -u http://127.0.0.1:8080/verification/ -active -preflight -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC -output assessment-plan.json
.\vulnora.exe scan -u http://127.0.0.1:8080/verification/ -scope path -active -auto-probes=false -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC -profile profiles/php-lab-portable-binding-example.json -output assessment-report.json
.\vulnora.exe assessment-reconcile -plan assessment-plan.json -report assessment-report.json -output execution-trace.json
```

Expected on the vulnerable Windows PHP fixture with PDO SQLite: two confirmed parameter assessments; one plan deviation for SQL because read-only preflight cannot confirm the required `item` input. The deviation records an assessment conducted with separate scan-time approval, not unauthorized execution by the reconciliation command.
