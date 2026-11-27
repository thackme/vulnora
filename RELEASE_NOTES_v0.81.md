# Vulnora v0.81: Workflow hardening and restricted YAML compatibility

## New
- `request-workflow -config` accepts JSON or strictly limited YAML with the same version-1 schema.
- YAML supports root scalar fields and a flat `steps` list with scalar entries; no anchors, tags, nested maps, or implicit operations. Unknown fields and duplicate YAML keys are rejected.
- Optional `max_network_requests` bounds *all attempted HTTP requests*, including the GETs used for live form revalidation. Its default is conservatively derived for backwards compatibility with v0.80 JSON files.
- Reports show `network_requests`, `runtime_validation_requests`, and `assessment_request_attempts`, separately from completed `assessment_requests`.
- Workflow reports include `skipped_steps` when execution stops early.
- Header-only assessment results omit irrelevant comparison flags and empty reflection data.
- Added v0.81 JSON/YAML examples, unit tests, and regression assertions.

## Compatibility and security
- Old JSON v1 workflow files remain supported; step bindings and private-lab requirements unchanged.
- YAML support applies to the reviewed workflow runner only, not every Vulnora JSON input.
- Two registered GET operations remain: `response.compare` and `response.header_observe`.
- No automated vulnerability confirmation, browser execution, POST submission, or autonomous workflow generation.
- The network request budget counts attempts before making HTTP calls; budget exhaustion prevents extra requests.
- The live PHP lab and Windows runtime require user-side validation. Automated tests use local Go HTTP test servers.

## Example

```powershell
.\vulnora.exe request-workflow -config .\examples\reviewed_workflow_v081.yaml -plan
.\vulnora.exe request-workflow -config .\examples\reviewed_workflow_v081.yaml -authorize-lab -active -output .\workflow-v081.json
Get-Content .\workflow-v081.json
```

The sample refers to `templates-v073.json` and `headers-templates-v079.json` in the project root; generate or copy these as needed.
