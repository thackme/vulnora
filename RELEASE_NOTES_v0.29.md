# Vulnora v0.29: Dynamic Approved Form State

## Changes

- Added `http.form_extract`, making 40 registered operations.
- Reads quoted HTML input values from exactly one explicitly approved same-origin POST form. Returns form-urlencoded data without logging values. Supports hidden and text input elements; fails closed for unhandled fields or ambiguous forms.
- Existing `http.form_field_replace` changes one field while preserving all other extracted values.
- The `workflow_session` request context carries a server-issued session cookie across form fetches and POST submissions.
- Workflow example fetches a fresh form before each POST, handling a one-time server-side CSRF token without hardcoding its value.
- Records redacted form extraction/mutation provenance in observation evidence.
- Does not automatically submit discovered POST forms, infer an arbitrary app's CSRF scheme, execute JavaScript, or confirm XSS.

## Windows validation

Start the fixture in a separate terminal:

```powershell
php -S 127.0.0.1:8080 -t lab
```

Run from the extracted project root:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -active `
  -auto-probes=false `
  -workflows examples/dynamic-approved-form `
  -output dynamic-approved-form.json
```

Expected: `workflows_executed=1`, `workflow_requests=4` (GET, POST, GET, POST), `active_requests=2`, one observation named **Approved dynamic form with refreshed server-side CSRF state**, and zero errors. PHP-disclosure findings may still appear.

Inspect only sanitized evidence records in the report. No CSRF token or PHPSESSID should appear in the output.

## Limitations

HTML extraction deliberately supports only a bounded subset of static forms with quoted attributes and input types `hidden` and `text`. Dynamic JavaScript form population, select/textarea fields, multipart forms, anti-automation pages, cookie policies, framework-specific refresh mechanisms, and full browser behavior are not supported. It is unsuitable for unreviewed production form submissions.

Use only against systems you own or are explicitly authorized to assess.
