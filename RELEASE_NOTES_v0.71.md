# Vulnora v0.71: Offline Request-Template Contracts

v0.71 connects the normalized input inventory and offline operation-binding plan to a **non-executable request-template contract**. This is an incremental portability milestone, not automatic vulnerability assessment.

## New command

```powershell
.\vulnora.exe request-templates -inventory inputs-v070.json -plan plan-v070.json -output templates-v071.json
.\vulnora.exe request-templates -validate templates-v071.json
```

Both modes make **zero HTTP requests**. The command rejects mismatched inventory/plan targets, duplicated inputs, out-of-origin request templates, parameter values embedded in URLs and candidates not supported by the inventory.

Each offline template contains the HTTP method, canonical query-free endpoint, assessment field name, known form-control roles/types, required/disabled flags, form encoding, the unverified candidate operation when applicable and prerequisites which remain unmet.

The schema deliberately has **no request-body, cookies, credentials, hidden-field values, payload values, or execution authorization**. Runtime values must be obtained from an explicitly approved application session in a later release. A template is not evidence that a site is vulnerable or safe.

## Example run

```powershell
.\vulnora.exe input-inventory -report examples/input-inventory/sample-discovery.json -output sample-inventory.json
.\vulnora.exe input-plan -inventory sample-inventory.json -output sample-plan.json
.\vulnora.exe request-templates -inventory sample-inventory.json -plan sample-plan.json -output sample-templates.json
.\vulnora.exe request-templates -validate sample-templates.json
```

Sample result: six inputs, three unverified GET candidates, one POST requiring review and two blocked manual-review inputs.

## Testing

- `go test ./...` and `go vet ./...` passed.
- Windows AMD64 binary cross-built successfully.
- CLI end-to-end sample inventory, planning, generation, and validation passed.
- Negative tests cover mismatched targets, forged sensitive POST candidates, scope violations, query-bearing URLs and support-field value exclusion.

## Known limits

- This is a static offline contract, **not** a ready-to-send HTTP request.
- Unknown or missing control metadata is flagged rather than filled with invented values.
- Shared endpoint grouping may not distinguish multiple HTML forms with the same method and action. This needs a stable form identifier in future releases before any active submission.
- v0.71 does not extend authorization to internet-facing sites, execute tests, or integrate the planned LLM.
