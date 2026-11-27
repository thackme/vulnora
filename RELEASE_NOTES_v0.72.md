# Vulnora v0.72: Precise Form Identity and Offline Request Preparation

This is a non-executable request-review release. No application-specific DVWA features, active probes, authorization, or LLM generation have been added.

## Changes

- Crawled HTML forms now carry a stable, **value-free** `form_id` computed from the source page, form ordinal, action, method and field names. This distinguishes multiple same-action forms found on a page. Input values, hidden tokens and credentials never enter the identifier.
- Offline input inventory and binding proposals can retain `form_id` for a uniquely matched form.
- An input name repeated across several forms with the same method/action is marked `ambiguous_form_binding` and moved to manual review instead of binding fields from unrelated forms.
- Request templates retain available form identity and reject invalid or forged identities during offline validation. Existing older JSON reports without form IDs remain supported, but form identity is unverified.
- New `request-prepare -templates FILE [-output FILE]` produces an offline operator-review report identifying missing runtime values, exact binding, authentication, and safe baseline confirmation. It **never sends a request**, fills values, gives authorization, or generates payloads.
- The existing scan/workflow functionality is retained.

## Windows validation

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -auto-probes=false -output discovery-v072.json
.\vulnora.exe input-inventory -report discovery-v072.json -output inputs-v072.json
.\vulnora.exe input-plan -inventory inputs-v072.json -output plan-v072.json
.\vulnora.exe request-templates -inventory inputs-v072.json -plan plan-v072.json -output templates-v072.json
.\vulnora.exe request-templates -validate templates-v072.json
.\vulnora.exe request-prepare -templates templates-v072.json -output review-v072.json
```

The first scan needs the bundled PHP lab running; all subsequent commands are offline. For a fully offline test, use `examples/input-inventory/sample-discovery.json` with `input-inventory`, followed by the same pipeline. The sample produces 6 reviews: 3 `needs_runtime_confirmation`, 1 `needs_manual_review`, 2 `blocked`.

## Validation

`go test ./...`, `go vet ./...`, Windows AMD64 cross-build, and sample CLI generation/validation passed. Negative tests cover ambiguous same-action form fields, exact ID retention, required runtime prerequisites and value-free form IDs.

## Deliberate limitations

- Form identity is only stable within equivalent HTML form ordering. JavaScript-created forms and DOM mutation are not covered.
- The inventory remains **parameter-centric**. If multiple forms contain the same method/action/field, the field is conservatively blocked; separate selectable per-form inventory entries are future work.
- Older reports lacking IDs cannot establish exact form binding.
- Runtime hidden values, CSRF refresh, baseline input values, exact authenticated state and non-mutating behavior require independent confirmation.
- These templates are not executable and do not establish vulnerability or exploitability. No GitHub push was made.
