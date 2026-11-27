# Vulnora v0.70: Structured form contracts and offline binding plan

## What changed
- Scanner form records preserve **value-free control metadata**: `name`, `type`, `role`, `required`, `disabled`; form `enctype` is recorded. Existing `fields` remains for backwards compatibility.
- **No raw form field values or hidden CSRF secrets** are added to scan JSON. The crawler is intentionally not a browser and cannot infer JavaScript-generated controls.
- `input-inventory` uses form-control role metadata when available. Submit controls, hidden support fields and disabled controls are kept in the inventory but **never suggested as independent test targets**.
- New offline `input-plan` uses a fixed, read-only catalog of registered Go verification operation names and their explicit evidence/prerequisite requirements to produce **non-executable** proposals. It does not authorize, create an executable workflow, or send probes.
- Legacy scan JSON lacking `controls` remains valid; missing metadata is reported as an unmet prerequisite.

## Windows commands
```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -auto-probes=false -output discovery-v070.json
.\vulnora.exe input-inventory -report discovery-v070.json -output inputs-v070.json
.\vulnora.exe input-plan -inventory inputs-v070.json -output plan-v070.json
```

Existing authorized session discovery can be used to produce the discovery report (environment variable values are never copied into the input-plan output).

For the **bundled offline sample**, which needs no web server:
```powershell
.\vulnora.exe input-inventory -report examples/input-inventory/sample-discovery.json -output sample-inventory-v070.json
.\vulnora.exe input-plan -inventory sample-inventory-v070.json -output sample-plan-v070.json
```
Expected: 6 inputs; 3 unverified candidates, 1 needs request template, 2 manual review.

## Safety and limits
- Input name matching is a weak applicability hint, never vulnerability confirmation.
- `input-plan` performs no network requests, form submissions, login, security-level changes, or payload generation.
- Dynamic forms, HTML `required`/`disabled` edge cases, duplicated controls, form-specific selection, and actual runtime semantics still need independent validation. Field metadata does **not** constitute a ready-to-replay form request template.
- No GitHub operations performed.

## Verification performed
- `go test ./...`
- `go vet ./...`
- Windows AMD64 cross-compilation
- Offline sample inventory + binding plan
- Regression tests for control-role extraction, secret-value omission, backward-compatible inventory and invalid input URL rejection.
