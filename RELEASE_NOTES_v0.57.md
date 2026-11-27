# Vulnora v0.57: Authenticated controlled GET differential assessment

This release introduces **`auth-sql-check`**, which performs an authenticated HTML discovery and then optionally checks one explicitly authorized GET form parameter using four bounded, read-only inputs. The same HTTP client and cookie jar are used throughout authentication, discovery and the controlled check.

## What is included

- One explicitly approved private-IPv4 lab target and exact, in-scope SQL check endpoint.
- Environment-variable credentials; login data and session cookies never appear in exported JSON.
- Authenticated protected-page verification and bounded HTML discovery (maximum 20 pages).
- Form-binding requirement: the exact `-sql-endpoint` and `-sql-param` must appear in an authenticated discovered GET form.
- `-active` must be provided separately from `-authorize-lab` or execution is rejected **before any network request**.
- Four bounded GET requests: a numeric reference row, true predicate, false predicate and numeric missing-row control. No changes to database records, no automatic probes, uploads or additional form submissions after login.
- Response status and SHA-256 hashes recorded in `sql_assessment`; bodies, cookies and submitted values are not exported.
- Conservative outcomes: `differential_observed` if the two expected response groups match and differ, otherwise `inconclusive`. A differential does **not** independently confirm a SQL injection vulnerability. Server-specific markers and stable negative controls will be needed to raise confidence.

## Windows test with your isolated DVWA on Metasploitable

Set the credentials as in v0.56, then:

```powershell
.\vulnora.exe auth-sql-check `
  -u http://192.168.189.128/dvwa/ `
  -login-url http://192.168.189.128/dvwa/login.php `
  -verify-url http://192.168.189.128/dvwa/index.php `
  -sql-endpoint http://192.168.189.128/dvwa/vulnerabilities/sqli/ `
  -sql-param id `
  -reference-id 1 -missing-id 99999 `
  -authorize-lab -active `
  -max-pages 15 `
  -output dvwa-auth-sql-v057.json
```

If the DVWA `security=high` cookie changes SQL module behavior, an `inconclusive` outcome is appropriate. Do not interpret `inconclusive` as proof the application is secure. Do not change DVWA's security level automatically.

Do not run against public applications or shared networks. The tool only accepts explicit HTTP private IPv4 lab addresses and strict target-path scoping. `auth-discover` remains passive and unchanged.

## Tests

- Full Go test suite and `go vet ./...` passed.
- Authenticated HTTP local integration tests: positive response differential, negative response control, missing active approval, and unobserved endpoint binding passed.
- Windows AMD64 executable cross-compiled.
- Real Metasploitable DVWA execution awaits Windows validation.

## Next

Validate real DVWA behavior and build stronger semantic verification, stable control matching and workflow-based execution before any confirmed-vulnerability claim. Continue working toward reusable Go operations that can later be composed from LLM-generated JSON/YAML, after real-world compatibility is established.
