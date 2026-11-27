# Vulnora v0.28: Approved Form Field Preservation

- Adds `http.form_field_replace`, a reusable operation to mutate one existing form-encoded field while preserving other fields.
- Example `examples/approved-form/preserve.yaml` explicitly approves a POST endpoint. It reuses form-encoding, request and reflection operations.
- The local fixture requires an unchanged `mode=preview` field and static lab-only CSRF token. The token is **not** automatically discovered, refreshed or protected from report exposure; real CSRF handling remains app-specific.
- The operation rejects missing, duplicated, oversized and invalid field mutations.
- Existing 38 operation identifiers are unchanged; registry now has 39.
- POST remains opt-in with `-active`, and automatic probes can be suppressed with `-auto-probes=false`.
- Reflection remains diagnostic, never confirmed XSS.

## Windows test

`php -S 127.0.0.1:8080 -t lab`

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active -auto-probes=false `
  -workflows examples/approved-form `
  -output approved-form.json
```

Expect 1 observation for `/approved-form.php` and 2 active POST requests; no automatic GET reflection probes.
