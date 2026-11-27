# Vulnora v0.99.48 — Patch 16: R4 negative-control reporting

Incremental patch over the current Patch 15 repository. Backup first; overwrite only four source files.

## Behavior
- The existing `verify.php_deserialization_canary` operator emits `confirmed` for harmless object wakeup proof, `assessed_no_finding` for valid secure controls without the marker, or `inconclusive` for unexpected statuses or invalid control markers.
- Successful negative requires object/scalar/malformed controls and expected statuses `200/200/422`. Errors and missing diagnostics stay inconclusive.
- A `parameter_assessments` row records the R4 result. `workflow_outcomes` becomes `assessed_no_finding` on the secure fixture, without a vulnerability finding.
- Existing active/pasive gates and fixed, property-free lab-only serialized object are preserved.

## Install
Extract ZIP at `D:\EST_Test\EST_3\vulnora`, keeping paths and replacing matching files.

## Tests (from complete Windows repository)
```powershell
go test ./internal/scanner -run '^TestV033Deserialization' -count=1
go test ./internal/operations/verification -run 'TestR4Explicit|TestDeserializationProof' -count=1
go test ./... -count=1
go vet ./...
```

## New evidence
The historical JSON fixture reports remain unchanged. Re-run your existing local PHP fixtures to produce new reports and inspect `parameter_assessments`, `workflow_outcomes`. The vulnerable fixture produces `confirmed`, secure fixture produces `assessed_no_finding`, malformed or invalid controls `inconclusive`. The fixtures are not claims of a Mutillidae vulnerability.

## Validation here
Focused R4 scanner, response-operator tests passed; `go build ./cmd/vulnora` and `go vet ./...` passed. The complete historical test suite could **not** be certified in the supplied source-only ZIP because `examples/` (other fixture families), `checks/`, `intelligence/` are missing; the full suite needs your complete repository.

Both mandatory v0.99.48 tracks remain open; v0.99.49/50 and 31/31 acceptance milestones remain unchanged.
