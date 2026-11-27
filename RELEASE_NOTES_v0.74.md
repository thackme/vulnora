# Vulnora v0.74 : Controlled GET Comparison

## Added
- `request-get-compare` command for a single exact form ID and the registered `response.compare` binding.
- Independent `-authorize-lab` and `-active` confirmation.
- Live source-form revalidation immediately before executing two bounded GET comparisons.
- Simple alphanumeric safe baseline/changed values, maximum 64 characters.
- Redacted evidence: HTTP status, body size, SHA-256 fingerprints, request count and difference flags.
- Regression tests for denied approval, successful comparison, and stale form refusal.

## Guardrails and limitations
- Private literal-IP lab targets only; same-origin requests; no redirects or proxy use.
- Only a single-input GET form; no POST, login, cookies, stateful controls, or credential handling.
- Maximum 1 MiB response per comparison, 15 seconds maximum timeout.
- No vulnerability is established by differing response fingerprints.
- This release deliberately connects only the `response.compare` candidate; general workflow execution remains future work.
- Reuse v0.73.1-generated `templates-v073.json` from the same active lab app.

## Windows example
```powershell
.\vulnora.exe request-get-compare -templates .\templates-v073.json -form-id form_cd82afed6f63934c -baseline hello -changed world -authorize-lab -active -output .\compare-v074.json
Get-Content .\compare-v074.json
```
