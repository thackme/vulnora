# Vulnora v0.93.2: Operator-owned GET form baseline configuration

## Changes
- Adds `scan -sql-form-values <local JSON>` for explicit, matched GET form contexts.
- Config fields can reference an environment variable (`{"env":"NAME"}`), or use a non-sensitive literal (`{"literal":"..."}`). Literal values for sensitive field names are rejected.
- Supports an optional non-secret `test_parameter` / `baseline_value` pair to replace the default SQL GET baseline `1`.
- Requires a short non-secret `baseline_contains` indicator on configured forms; if the initial fetched response does not contain it, the attempt stops inconclusively before SQL control requests.
- Prevents configured field values from appearing in report URLs, checked URLs, response evidence or request transport errors.
- Reports configured field *names* and whether the baseline marker matched. Passwords and environment variable values are not written to reports.
- Preserves existing workflows and `verify.sql_boolean_get` operator; no POST testing is added.

## Security notes
- Do not store actual passwords, session cookies, tokens or private account identifiers in workflow JSON/YAML or reports. Use local environment variables for secrets.
- The form configuration file identifies one exact HTTP(S) action including required routing query parameters, e.g. `page=user-info.php`. The scanner does not automatically submit unrelated forms.
- The baseline marker is a user-supplied non-secret assertion about the response; ensure it reflects successful application processing, not merely common page navigation.
- This feature is for authorized assessment. SQL observations are indicators, not confirmed exploitation.
- **GET form caveat**: even though form secrets are redacted from generated reports, the remote server and network intermediaries can see GET query parameters. Test credentials must be low-privilege, lab-only, disposable, and used over HTTPS outside an isolated lab. Do not use production passwords with GET forms.

## Windows usage
1. Copy `sql-form-values.example.json` to `sql-form-values.local.json`, replace the example action/username/success marker, and keep secrets out of the file.
2. Set `$env:VULNORA_FORM_PASSWORD` from a private `Read-Host -AsSecureString` prompt.
3. Run:
```
.\vulnora.exe scan `
  -u "http://192.168.28.130/mutillidae/index.php?page=user-info.php" `
  -scope path -max-pages 1 -max-requests 16 -timeout 30s `
  -session-cookie-env VULNORA_MUTILLIDAE_COOKIE `
  -session-verify-url "http://192.168.28.130/mutillidae/" `
  -session-verify-marker "Logged In Admin" `
  -workflows .\workflows -workflow-ids generic-sql-get `
  -sql-form-values .\sql-form-values.local.json `
  -active -auto-probes=false -output .\mutillidae-v0932.json
```
4. Inspect `parameter_assessments` and `stats`. A missing/nonmatching baseline marker produces `inconclusive`, not a false negative.

## Validation
`go test ./...`, `go vet ./...`, Windows AMD64 cross-compile, positive controlled GET case, baseline-marker negative case, missing-environment fail-closed case, v0.93.1 regression coverage.
