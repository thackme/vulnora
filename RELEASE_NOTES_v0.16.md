# Vulnora v0.16: Explicit Authorization Policy Observations

- Added `response.policy_violation_observed` as a reusable Go response operation (25 registered operations).
- Requires two independent named contexts, a protected marker and a denial/login marker. Checks a lower-role response against a higher-role reference response.
- An observed policy violation is only a diagnostic candidate; it cannot alone produce a confirmed vulnerability or a verified capability.
- Added safe and intentionally misconfigured PHP lab examples at `lab/protected-report.php` and `lab/protected-report-insecure.php`.
- Added `examples/authorization-policy` with both secure and misconfigured demonstration workflows.
- Existing workflow names, flags and functionality remain compatible.

## Windows test

Set the example environment variables in PowerShell and run the local PHP lab:

```powershell
$env:VULNORA_VIEWER_COOKIE = "vulnora_role=viewer"
$env:VULNORA_ANALYST_COOKIE = "vulnora_role=analyst"
php -S 127.0.0.1:8080 -t lab
```

In a separate terminal with the same variables set:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -auth-contexts auth-contexts.example.json -workflows examples/authorization-policy -output policy-report.json
```

Expected: one `observed` policy exposure candidate on the intentionally misconfigured fixture, zero on the secure fixture. HTTP 200 alone, response differences and login pages are insufficient for an observation. Only test systems you own or are authorized to assess.
