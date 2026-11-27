# Vulnora v0.61: Semantic Result Evidence for Authenticated SQL Checks

v0.60 validated authenticated DVWA security-level configuration, but full HTML response hashes differed across all four SQL controls. This release adds **optional**, application-configurable semantic record extraction. It does not presume that different HTML bodies establish an SQL injection vulnerability.

## Features

- `auth-sql-check -sql-semantic-rules rules/dvwa-record-example.json` loads an explicit bounded JSON rule for extracting stable, relevant record fields from four controlled HTML responses.
- The RE2 `record_pattern` must have at least one capture group. Only captured values are compared, and the report exports **counts and SHA-256 hashes**, not actual record values, input strings, response HTML, credentials or cookies.
- Semantic control criteria: the known ID must yield one or more extracted records; the true predicate must produce identical extracted records; both false and missing-ID controls must yield zero records.
- A passing semantic comparison yields `semantic_differential_observed`, **not** confirmed SQL injection. Failing or absent patterns remain `inconclusive`.
- Existing `auth-sql-check` behavior is preserved when `-sql-semantic-rules` is not provided.
- File inputs are capped at 8 KiB, patterns at 1024 bytes, output matches at 128 per request. JSON unknown keys are rejected. No further HTTP requests are introduced beyond the prior four bounded controls.

## Run on authorized isolated Metasploitable DVWA

Set `VULNORA_USERNAME` and `VULNORA_PASSWORD` in your PowerShell session, then:

```powershell
.\vulnora.exe auth-sql-check `
  -u http://192.168.189.128/dvwa/ `
  -login-url http://192.168.189.128/dvwa/login.php `
  -verify-url http://192.168.189.128/dvwa/index.php `
  -security-level low `
  -security-verify-url http://192.168.189.128/dvwa/security.php `
  -sql-endpoint http://192.168.189.128/dvwa/vulnerabilities/sqli/ `
  -sql-param id `
  -reference-id 1 -missing-id 99999 `
  -sql-semantic-rules rules/dvwa-record-example.json `
  -authorize-lab -active -max-pages 15 `
  -output dvwa-auth-sql-v061.json
```

The example rule matches pairs of `First name` / `Surname` labels, without including the reflected `ID` input. DVWA versions may use different HTML: if no record groups are captured, `inconclusive` is the correct outcome and the rule should be reviewed against authorized local evidence. Rule patterns are configuration, not proof of a vulnerability.

## Test coverage and limitations

Unit and integration tests include distinguishing reflected inputs from stable records, refusal when known controls are empty, false and missing-row controls, unknown JSON fields and BOM loading, and end-to-end authenticated four-request verification against a simulated PHP-style form. No direct connection to the user's Metasploitable VM was possible in the build environment.

The rule-based comparison is currently available through `auth-sql-check`; exposing the same operation in the general YAML/JSON workflow registry is future work. Independent real-world SQL exploitability and broad portability remain unverified.
