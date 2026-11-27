# Vulnora v0.93.3.1: POST select-field support

- Accept explicitly configured `select` controls as SQL POST test parameters; retain rejection of radio/checkbox and other unsupported choices.
- Add optional `sql_control_style: "numeric"` to POST form configuration. Requires a decimal baseline of 1 to 12 digits and uses fixed controls `<baseline> AND 1=1` and `<baseline> AND 1=2`. Default POST controls remain quoted string variants.
- Existing request-budget, explicit `post_read_only`, exact action, scope and evidence controls unchanged.
- Local regression tests verify positive numeric-select POST and rejection of nonnumeric numeric baseline.
- `go test ./...`, `go vet ./...`, Windows AMD64 build passed.
- Live DVWA Medium validation not yet performed. A positive differential is an observation, not independent proof of SQL injection.

DVWA sample config is `sql-form-values.dvwa-medium.example.json`. Confirm the action, form fields and result/deny markers against the deployed DVWA instance. Protect the lab cookie and do not include secrets in JSON.
