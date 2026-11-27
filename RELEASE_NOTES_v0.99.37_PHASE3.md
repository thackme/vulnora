# Vulnora v0.99.37 Phase 3 — Offline dynamic conditional selection

This incremental patch adds `request-compose -conditional-candidates`, which uses **already collected** inventory and reviewed request-template contracts to select supported GET operations and generate an explicitly conditional, bounded workflow.

- Requires exact target, form, source-page, endpoint, parameter, and control identity through the existing composition validator.
- Restricts selected operations to registered bounded `response.compare` and `response.header_observe`; POST and other unsupported operations do not become active candidates.
- Automatically adds `depends_on: input_XX_compare` and `when: observed` to each header step, for **each selected form**, and retains original assessment/network budgets.
- Emits `candidate_workflow.json`, `candidate_workflow.yaml`, individual template bundles, `composition_report.json`, and `selection_review.json` with an explicit `conditional_candidate_review` status.
- Produces **no HTTP requests**, and the candidate output is **not authorization**. A human must review all generated files before separately opting in to `request-workflow -conditional -authorize-lab -active` against an approved private lab.
- Original `request-compose` without the new flag remains unchanged.
- This is restricted automatic input-to-workflow selection, **not** general vulnerability recognition, arbitrary authenticated application support, or exploit chaining.

## Windows validation

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe request-compose -inventory inventory-v073.json -templates templates-v073.json -baseline hello -changed world -out-dir selected-v09937-phase3 -conditional-candidates
Get-Content .\selected-v09937-phase3\candidate_workflow.yaml
$r = Get-Content .\selected-v09937-phase3\selection_review.json -Raw | ConvertFrom-Json
$r.rows | Format-Table form_id,method,decision
$r.dependency_review | Format-Table from,to,status
.\vulnora.exe request-workflow -config .\selected-v09937-phase3\candidate_workflow.yaml -plan
```

The expected historical inventory has one eligible GET form and one POST form marked `needs_approval`.

The parent release version stays v0.99.36 pending the final acceptance process.
