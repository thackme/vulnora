# Vulnora v0.62: Bounded SQL context strategies and semantic evidence

## Added

- `auth-sql-check -sql-strategies rules/sql-context-strategies.json` reads an opt-in, UTF-8-with-or-without-BOM JSON config.
- The config selects reviewed, fixed Go strategy names: `numeric_and`, `string_and`, `string_and_comment` and optional `string_or_comment_diagnostic`. Arbitrary user-supplied payload strings are not accepted.
- Four controls (known, true, false, missing) are independently evaluated for each strategy, with at most four strategies (16 GET requests). Stop after the first non-diagnostic, evidence-backed differential. Any redirect or incomplete sequence stops all further strategies.
- Semantic evaluation still uses `-sql-semantic-rules`, never exports raw records or payloads, and does not claim confirmed injection from a response differential alone.
- Report now includes `strategy_results` (per-strategy outcome, request count and semantic control evidence) and optional `selected_strategy`.
- The OR-comment variant is **diagnostic only**. Its false predicate can still select a real record and must not be used as a reliable boolean verification pair.
- Without `-sql-strategies` the prior four-request numeric behavior remains unchanged.

## Windows lab test

With `VULNORA_USERNAME` and `VULNORA_PASSWORD` configured for the owned, isolated DVWA installation:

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
  -sql-strategies rules/sql-context-strategies.json `
  -authorize-lab -active -max-pages 15 `
  -output dvwa-auth-sql-v062.json
```

**Interpretation:** If the original numeric pair fails, the quoted-string pair should be evaluated next. Depending on the DVWA SQL context, results may remain inconclusive. `semantic_differential_observed` is controlled evidence, not a confirmed exploitation claim. Never scan a system you do not control or have explicit authority to test.

## Verification

Go unit/integration regression, `go vet ./...`, Windows cross-build and archive integrity checks. Actual Metasploitable DVWA response behavior requires separate Windows validation.
