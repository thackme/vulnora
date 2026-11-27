# Vulnora v0.73: First runtime form-contract validation

This incremental release does **not** implement active vulnerability probes, form submission, or authentication confirmation.

## New command

```powershell
.\vulnora.exe request-runtime-check -templates templates-v073.json -authorize-lab -output runtime-v073.json
```

- Re-fetches the original source page once per page, using GET only, after explicit `-authorize-lab` approval.
- Supports private literal-IP lab hosts only; never follows redirects or uses environment proxy settings.
- Checks precise `form_id`, action, method, encoding and control names, types, required and disabled state against the approved template.
- Fails closed on stale or missing form identity, unsupported POST or non-`response.compare` operations, missing source page, HTTP errors and structure changes.
- Exports only decisions/reasons, not cookies, form values, bodies or headers.
- Propagates `source_page` through inventory, templates and offline review reports so v0.73 templates retain the original form location.

## Generate fresh templates

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -auto-probes=false -output discovery-v073.json
.\vulnora.exe input-inventory -report discovery-v073.json -output inputs-v073.json
.\vulnora.exe input-plan -inventory inputs-v073.json -output plan-v073.json
.\vulnora.exe request-templates -inventory inputs-v073.json -plan plan-v073.json -output templates-v073.json
.\vulnora.exe request-prepare -templates templates-v073.json -output review-v073.json
.\vulnora.exe request-runtime-check -templates templates-v073.json -authorize-lab -output runtime-v073.json
```

Existing v0.72 templates lack `source_page` and will fail closed for runtime validation. Regenerate them from the discovery JSON using the new binary. A matched form does **not** mean active scope, credentials, session state, safe test inputs or vulnerability are verified. The subsequent milestone will handle independent authentication checks and bounded request execution.
