# Vulnora v0.25: Discovered GET Parameter Targeting

- Adds `for_each: get_parameter` and the `@candidate`, `@parameter`, `@probe_marker` bindings for YAML/JSON workflows.
- Executes harmless baseline/marker reflection tests on discovered GET URL parameters and GET form fields, **only with `-active`**.
- Maintains a bounded 10-candidate workflow budget and existing 20-active-request global budget.
- Reports attempted, not-observed, inconclusive, and skipped inputs under `parameter_assessments`.
- Discovers POST fields but does **not** submit them. Explicit POST workflows remain available with `-active`.
- No XSS confirmation; matches are observations only. Authentication and scope safeguards retained.

## Windows lab

```powershell
php -S 127.0.0.1:8080 -t lab
```

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -workflows examples/dynamic-parameters -output dynamic-report.json
```

Expected: One consolidated GET reflection observation for `search` (tested via two discovered URLs), POST field `message` skipped, and a `parameter_assessments` array with per-target outcomes. The older auto-reflection probe is suppressed when this explicit workflow is selected to avoid double counting.
