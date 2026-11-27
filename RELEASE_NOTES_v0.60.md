# Vulnora v0.60: Authenticated DVWA Security Form Submission

The v0.59 approach only set a `security=low` cookie. An older DVWA instance may require changing the setting through its actual authenticated security form. v0.60 changes that behavior.

- Authenticates using the existing environment-variable credentials and maintains one cookie jar.
- Retrieves the approved `/dvwa/security.php` page, requires a unique form using POST, a `security` select containing `low`, and supported hidden/submit controls.
- Submits `security=low` using the form's discovered submit control, within the explicitly approved private-lab path. The POST is not repeated or redirected automatically.
- Re-GETs the security page using the same authenticated session; only a clear indication of Low allows four bounded read-only SQL comparison requests.
- Missing or ambiguous settings forms, login redirects, unexpected responses and unconfirmed settings leave the SQL verification inconclusive, with zero SQL probes.
- All session cookies, passwords, POST values, and raw response bodies remain out of the JSON report.

## Windows test

Use your existing `VULNORA_USERNAME` and `VULNORA_PASSWORD` environment variables, then run:

```powershell
.\vulnora.exe auth-sql-check `
  -u http://192.168.189.128/dvwa/ `
  -login-url http://192.168.189.128/dvwa/login.php `
  -verify-url http://192.168.189.128/dvwa/index.php `
  -security-level low `
  -security-verify-url http://192.168.189.128/dvwa/security.php `
  -sql-endpoint http://192.168.189.128/dvwa/vulnerabilities/sqli/ `
  -sql-param id -reference-id 1 -missing-id 99999 `
  -authorize-lab -active -max-pages 15 `
  -output dvwa-auth-sql-v060.json
```

`security_assessment.outcome` must be `verified` before four SQL requests are attempted. SQL `differential_observed` is not a confirmed SQL injection finding. Actual Metasploitable DVWA behavior requires Windows validation; local tests use a representative simulated security form, not the actual DVWA server.
