# Vulnora v0.58: Form-Aware Authenticated SQL Response Controls

This release follows a real Metasploitable DVWA v0.57 result: four identical 200 response hashes despite successful authenticated discovery. It does not declare the target vulnerable based on response differences alone.

## Changes

- The authenticated SQL check now preserves **one discovered GET submit control** (for example `Submit=Submit`) when sending bounded true/false/missing-record controls. It will not guess when multiple submit controls or matching forms exist.
- SQL verification responses no longer follow HTTP redirects. A 3xx result immediately produces an `inconclusive` assessment, with `redirect_detected` and status recorded. This avoids mistaking a login page's final HTTP 200 for valid SQL output.
- A login form returned with HTTP 200 is detected through its username/password input names and classified `inconclusive`.
- Evidence now includes `form_submit_field` and per-request `response_paths` with no submitted values, credentials, cookies or response bodies.
- Authenticated crawling, private-lab restrictions, explicit approval, four-request maximum, separate login verification and existing Go workflow packages remain unchanged.

## Windows DVWA validation

Keep the existing `VULNORA_USERNAME` and `VULNORA_PASSWORD` environment variables configured for your isolated DVWA VM.

```powershell
.\vulnora.exe auth-sql-check `
  -u http://192.168.189.128/dvwa/ `
  -login-url http://192.168.189.128/dvwa/login.php `
  -verify-url http://192.168.189.128/dvwa/index.php `
  -sql-endpoint http://192.168.189.128/dvwa/vulnerabilities/sqli/ `
  -sql-param id -reference-id 1 -missing-id 99999 `
  -authorize-lab -active -max-pages 15 `
  -output dvwa-auth-sql-v058.json
```

Inspect `sql_assessment.form_submit_field`, `http_statuses`, `redirect_detected`, `response_paths`, `outcome` and `reason`. Do not change DVWA's security level silently. `differential_observed` is not a confirmed SQL injection finding. `inconclusive` is not a clean bill of health.

## Verification

- `go test ./...`: passed
- `go vet ./...`: passed
- Windows AMD64 cross-build: passed
- Positive form-submit regression and negative redirect regression: passed

The actual Metasploitable DVWA result remains **pending Windows validation**. No GitHub updates were made.
