# Vulnora v0.85: Bounded DVWA SQL Confirmation and Exploitability Evidence

## Goal
Turn v0.84's observed SQL boolean response differential into a repeatable, **DVWA-specific** confirmation result when additional independent true/false predicates and stable controls agree. Preserve all existing v0.84 functionality and defer JavaScript/API/browser work.

## New command
```
vulnora dvwa-sql-confirm -u http://192.168.189.128/dvwa/ -expected-security low|high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active -output dvwa-low-v085.json
```

### Evidence and request budget
- Private/loopback IPv4 HTTP only, DVWA root `/dvwa/` only; explicit `-authorize-lab -active` mandatory.
- Reads `PHPSESSID=...; security=low|high` exclusively from a named environment variable (no cookie CLI flag).
- Rejects a mismatching expected security cookie value without contacting the server.
- Authenticated security preflight, GET form check, **eight read-only SQL GET controls**, and security postflight: **11 requests maximum** on successful execution.
- Two semantic control sets, each `(baseline, true, false, missing)`:
  1. Quoted boolean predicates using `1=1` and `1=2`.
  2. Different literal predicates using `2=2` and `2=3`.
- A finding is emitted only if both sets establish record equality (known = true; false = missing), records are nonempty for the known case, the known and missing record digests are stable across sets, and security checks before and after succeed.
- Successful classification: `confirmed_lab_boolean_sqli` and `bounded_boolean_query_influence_demonstrated`. The emitted finding is **unrated**. It documents conditional record-selection behavior only, not extraction of secrets, arbitrary data reading, authentication bypass, or broader system compromise.
- Incomplete or conflicting evidence: `not_demonstrated`, `inconclusive`, or `not_assessed`; never a confirmed finding.
- Request payloads, cookie/session values, and response bodies are never exported. Redacted semantic counts, SHA-256 evidence and operation metadata are included.
- This command deliberately targets the DVWA GET `id` form and is **not** a general PHP SQL injection scanner.

## Validation
- `go test ./...`: passed.
- `go vet ./...`: passed.
- Windows AMD64 cross-compilation: passed.
- Loopback fixture tests: Low positive, High negative, inconsistency false-positive prevention, postflight security mismatch, missing GET form, cookie/security mismatch.
- **Real DVWA v0.85 validation is pending:** v0.84's real Low/High reports are the baseline, not results of this new command.

## Safety
Only run on an expressly authorized isolated DVWA installation. No SQL data extraction, schema enumeration, or state-changing operations. Use a new session if an old PHPSESSID was exposed and remove session environment variables after testing.
