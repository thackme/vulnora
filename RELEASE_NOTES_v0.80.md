# Vulnora v0.80: Reviewed Multi-Operation JSON Workflows

## Added
- `request-workflow -config workflow.json -plan` validates all steps, template bindings and total assessment budget entirely offline.
- `request-workflow -config workflow.json -authorize-lab -active -output workflow-report.json` dispatches reviewed operations in order, through the v0.79 operation registry.
- JSON workflow schema v1: target, max_assessment_requests, and 1-8 explicit ordered steps with independent reviewed template files, form IDs, operations, and harmless values.
- Supports `response.compare` (3 assessment GETs) and `response.header_observe` (1 assessment GET).
- Rejects insufficient budgets, mismatched targets, duplicate step IDs, unsupported operation IDs, stale/incorrect form bindings, and malformed values before sending traffic.
- Stops on inconclusive result, blocked assessment, or operation error, preserving per-operation evidence and outcomes.
- Added local HTTP integration tests for two-operation execution, fail-closed preflight, and early termination.

## Boundaries
- **JSON only** for executable multi-operation plans in v0.80. The legacy YAML/JSON discovery workflows remain available as before.
- Operator approval is required at execution time; workflow JSON and templates do not constitute approval.
- GET only, same private literal-IP origin, and only harmless ASCII test values. No POST, arbitrary requests, authentication handling, or vulnerability confirmation.
- Per-operation assessment requests are counted. Runtime form-revalidation GETs are separate and excluded from the assessment-request budget. A maximum of one read-only revalidation GET per operation is expected in the tested single-form case.
- The runner makes a fresh runtime form check for each operation. It does not reuse a stale authentication assertion.
- An operation execution error stops the workflow; since request counts may be unavailable on errors, the report does not imply an exact total of in-flight attempts.

## Windows example
Use the included `examples/reviewed_workflow_v080.json` and existing fresh `templates-v073.json` plus `headers-templates-v079.json` from the v0.79 validation. The example resolves templates relative to its own location.

```
.\vulnora.exe request-workflow -config .\examples\reviewed_workflow_v080.json -plan
.\vulnora.exe request-workflow -config .\examples\reviewed_workflow_v080.json -authorize-lab -active -output .\workflow-v080.json
Get-Content .\workflow-v080.json
```
