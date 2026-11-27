# Vulnora v0.82: Offline Dynamic Candidate Workflow Composition

## New command

`request-compose -inventory INVENTORY.json -templates TEMPLATES.json -baseline hello -changed world -out-dir candidate-v082 [-max-forms 2]`

The composer takes the **existing discovery-derived inventory** and **reviewed request templates**. It does not send HTTP requests, select exploit payloads, confirm vulnerabilities, or grant permission to execute anything. It selects up to four distinct, unambiguous, single-input GET forms with an exact matching discovered identity and registered `response.compare` binding.

For each eligible form, it creates one isolated `response.compare` template and one `response.header_observe` template using the existing approved rebinding rule. It emits strict version-1 JSON and YAML workflow candidates, plus a composition report listing included and skipped inputs. Budgets are derived from each operation: four assessment GETs and two runtime-validation GETs per form.

## Operator workflow

1. Generate inventory, binding plan, and request templates from a fresh scan, as in previous versions.
2. Run `request-compose` offline. Use a **new output directory** (the command refuses to overwrite an existing one).
3. Inspect `composition_report.json`, `candidate_workflow.yaml`, and both generated template files.
4. Validate the plan separately: `vulnora.exe request-workflow -config candidate-v082/candidate_workflow.yaml -plan`.
5. Execute **only against an approved private lab**, after reviewing values, form identity, selected operations, request limits, and effects: `vulnora.exe request-workflow -config candidate-v082/candidate_workflow.yaml -authorize-lab -active -output workflow-v082.json`.

## Scope and limitations

- Candidate generation is deterministic. This release does not implement LLM workflow generation, arbitrary operation selection, authenticated workflow composition, POST execution, or vulnerability confirmation.
- Multiple forms are ordered by endpoint, parameter, and form ID; by default at most two forms are included. Remaining candidates are reported as skipped.
- Unknown/sensitive, ambiguous, multi-control, state-changing, and unsupported operation bindings are excluded.
- The first inconclusive operation stops the workflow; later steps are skipped, preserving v0.81 fail-closed behavior.
- `-baseline` and `-changed` must be different, operator-chosen simple values. These are stored in the candidate plan and must be reviewed before execution.
- Existing v0.81 CLI commands and report semantics remain available.

## Validation

Go tests, `go vet`, Windows amd64 cross-compilation, and offline CLI generation/JSON/YAML plan parsing were run. Lab runtime testing on Windows remains pending.
