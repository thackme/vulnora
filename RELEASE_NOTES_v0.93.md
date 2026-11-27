# Vulnora v0.93: Generic SQL GET Differential Assessment (Phase 1)

## Added
- Registered `verify.sql_boolean_get`, a reusable read-only GET SQL boolean-differential operator.
- Declarative `workflows/generic-sql-get.yaml` using the existing `for_each: get_parameter` and operator registry.
- Controlled baseline, baseline repeat, true/false, repeated true/false requests. The operator returns an observation only for a stable, baseline-aligned differential. A result is **not** confirmed SQL injection.
- SQL input selection restricted to explicit URL query inputs (excluding routing `page`) and discovered GET form `testable_input` controls. POST submissions are deliberately not enabled in this phase.
- Every SQL control request uses a fresh response via the scanner's scope-limited, cookie-aware, hard-budgeted HTTP client. Crawler cache is not used for repeated controls.
- Active authorization gate (`-active`), request ceiling, existing state-changing request guards and 20-active-request ceiling.
- Regression tests for positive/negative fixture, reflected-input false positive, inactive scan, budget exhaustion and immutable two-step workflow validation.

## Known limitations
- Generic SQL assessment is GET-only in this release. POST form testing needs an explicit non-state-changing form approval gate and field-value preservation before adding a generic operator.
- The strict body comparison can produce false negatives when HTML contains dynamic values or the result format changes. It intentionally prioritizes low false-positive rates.
- A SQL boolean differential is a candidate indicator requiring analyst review. It does not establish access to database records, data extraction or RCE.
- The operator needs a meaningful baseline parameter value (for example a known valid lab record). Automatically seeded form values may not be valid and may therefore lead to `not_observed`.
- Use `-max-requests 12` or higher for a single candidate with a verified session: two session control requests, one crawl request and six SQL baseline/controls. The hard request ceiling always takes precedence.
- Keep `-timeout 30s` for the user's previously slow Mutillidae VM.

## Windows test example
```powershell
.\vulnora.exe scan `
 -u "http://192.168.28.130/mutillidae/index.php?page=user-info.php" `
 -scope path -max-pages 1 -max-requests 16 -timeout 30s `
 -session-cookie-env VULNORA_MUTILLIDAE_COOKIE `
 -session-verify-url "http://192.168.28.130/mutillidae/" `
 -session-verify-marker "Logged In Admin" `
 -workflows .\workflows -workflow-ids generic-sql-get `
 -active -auto-probes=false -output .\mutillidae-v093.json
```

The `username` field may not yield a meaningful differential if the seeded `1` is not a valid application record. Treat `not_observed` as an unproven result, not a clean bill of health.
