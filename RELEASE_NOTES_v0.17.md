# Vulnora v0.17: Policy-Aware Authorization Outcomes

This release adds two reusable operations (27 registered operations total):

- `response.authorization_decision`: evaluates an explicit `expected_access` (`deny` or `allow`) with a protected-content marker, denial/login marker, two distinct named request contexts, and an authorized reference response. Returns the conservative result `allowed`, `denied`, `violation_candidate`, or `inconclusive`.
- `response.policy_outcome_is`: tests one of those four outcomes inside a YAML/JSON workflow.

The new `evidence_records` for a matched policy outcome identify the outcome, expected policy, resource URL, context *names*, HTTP statuses, and SHA-256 response-body fingerprints. No cookie values or response bodies are stored in these new records. As with other URL fields, query strings might contain sensitive information and should be reviewed before sharing reports.

**Boundaries:** A named cookie context does not independently establish user identity or role. A missing protected marker, untrustworthy authorized reference, unrelated HTTP 200 page, or redirect is inconclusive. A 401/403 response or explicitly configured denial marker can support `denied`. A policy violation remains `violation_candidate` and is reported only as an `observed` diagnostic result. Neither operation can directly confirm a vulnerability or grant a verified capability.

## Windows lab example

In one PowerShell terminal:

```powershell
php -S 127.0.0.1:8080 -t lab
```

In the second terminal:

```powershell
$env:VULNORA_VIEWER_COOKIE = "vulnora_role=viewer"
$env:VULNORA_ANALYST_COOKIE = "vulnora_role=analyst"
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -auth-contexts auth-contexts.example.json `
  -workflows examples/authorization-decision `
  -output authorization-decision-report.json
Remove-Item Env:VULNORA_VIEWER_COOKIE,Env:VULNORA_ANALYST_COOKIE
```

Expected: 2 policy observations: `violation_candidate` for `protected-report-insecure.php` and `denied` for `protected-report.php`; 2 legacy PHP findings and 0 errors. This release preserves the v0.16 `examples/authorization-policy` demonstrations and earlier CLI behavior.

## Validation

- `go test ./...`: passed.
- Windows amd64 executable build: passed.
- Bundled PHP local integration run: passed, including both policy outcomes.
- Negative regression tests: redirect, HTTP 200 login page, unrelated public content, invalid reference, mismatched URLs or contexts, and prohibited vulnerability confirmation.
- No GitHub changes made.
