# Vulnora v0.24: PHP Input Diagnostics

- Added `response.reflection_new` (36 registered operations) with baseline and query-marker safeguards.
- Fixed a shared URL resolver bug where a parameterized absolute URL from `http.parameter_replace` was mistakenly treated as a relative path. Scope restrictions remain enforced.
- Reused existing `http.parameter_replace`, `php.error_detect` and response evidence logic; no new vulnerability-specific HTTP implementation.
- Added `examples/php-input/` workflows and three localhost PHP fixtures for reflection, error disclosure, and clean errors.
- Reflection is **only an observation**, not XSS; the lab HTML-encodes the input.
- PHP error disclosure remains `potential`, even when the configured signature matches.
- Workflow validation prevents using `response.reflection_new` as a direct confirmed vulnerability.

## Windows

Start the lab from the project root: `php -S 127.0.0.1:8080 -t lab`

Run:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -workflows examples/php-input `
  -output php-input-report.json
```

Expected: one controlled-reflection observation, one potential PHP error-detail finding, plus the two bundled legacy PHP hints. They demonstrate controlled local fixtures, not general exploitability.

No repository push was made.
