# Vulnora v0.78: Registered Assessment Operations

## Scope
- Introduces a deterministic Go `OperationRegistry`, `OperationExecutor`, and `OperationRequest`.
- Adds `request-operation` with a required exact form ID and explicit operation selection. A selected operation must match the reviewed template binding.
- Migrates `response.compare` to the registry while retaining the legacy `request-get-compare` command.
- Adds regression tests for registry extension, duplicate registration, missing approval, mismatched operation binding, and unknown form IDs.

## Boundaries
- Only `response.compare` is registered for live request assessment in this release. Other operations remain future integrations.
- The registered response comparison preserves live form revalidation, private IP/same-origin checks, GET-only restriction, request budget of three assessment GETs, bounded output, and no redirects.
- Registry dispatch validates operator approval, template structure, private-lab origin, form identity, and operation-to-template matching. Every future executor must independently enforce its operation-specific request and evidence policy.
- No vulnerability-specific confirmation, authenticated execution, POST submissions, arbitrary workflow code execution, or LLM integration is added.

## Example (PowerShell)
```powershell
.\vulnora.exe request-operation -templates .\templates-v073.json -form-id form_cd82afed6f63934c -operation response.compare -baseline hello -changed world -authorize-lab -active -output .\operation-v078.json
Get-Content .\operation-v078.json
```

## Compatibility
`request-get-compare` continues to invoke the same registered `response.compare` implementation and retains its JSON reporting schema.
