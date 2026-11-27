# Vulnora v0.93.3: Controlled Generic SQL POST Assessment

## Added

- `workflows/generic-sql-post.yaml` declares a fixed two-step POST assessment using a registered `verify.sql_boolean_post` Go operator.
- `for_each: post_form` selects only a discovered, in-scope POST form on the explicitly supplied target page.
- The local `-sql-form-values` configuration now supports `"method": "POST"` and **required** `"post_read_only": true` operator attestation. No POSTs are sent unless `-active` is present.
- Explicit `test_parameter`, `baseline_value`, `baseline_contains`, and optional `baseline_not_contains` protect the baseline. All other required form fields must have configured values.
- Exactly six POST submissions in a full run: baseline, repeated baseline, true, false, true, false. No arbitrary payloads, alternate methods, or write endpoints are supported. URL scope and hard transport request budget remain enforced.
- Values from environment variables stay in memory and POST bodies; reports contain only metadata and response hashes. Note that target-side application logs may capture request bodies.
- Separate submission paths are supported where the target page displays a POST form that submits to another in-scope URL.
- Report records contain `sql_control_posts`, parameter assessment outcomes, repeatability checks, and response fingerprints. Only observations are produced; SQL injection is **not** independently confirmed.

## Not supported

- Mutillidae User Lookup (SQL) is a GET form: this new POST workflow does not apply to that page.
- No automatic probing of login, file-upload, password-change or other side-effecting forms. Operator must independently verify and attest that a POST form is read-only before configuring it.
- Multipart POST, CSRF token harvesting, arbitrary request body templates, and automatic form submission without explicit configuration are unsupported.

## Safe local regression test (no external target required)

```powershell
go test ./internal/scanner -run TestV0933 -v
go test ./...
go vet ./...
```

## Live use (only after identifying an authorized, genuinely read-only POST form)

Create `sql-form-values.local.json` by adapting `sql-form-values.post.example.json` to the confirmed form action and test input. Replace every placeholder and use environment variable references for any sensitive field. Visit the **page containing the form**, not necessarily its POST action:

```powershell
.\vulnora.exe scan `
  -u "http://127.0.0.1:8080/form.php" `
  -scope host -max-pages 1 -max-requests 12 -timeout 30s `
  -workflows .\workflows -workflow-ids generic-sql-post `
  -sql-form-values .\sql-form-values.local.json `
  -active -auto-probes=false -output .\sql-post-result.json
```

The sample target is illustrative: it requires your own locally running authorized POST fixture. Do not point this workflow at an unverified write-capable form.
