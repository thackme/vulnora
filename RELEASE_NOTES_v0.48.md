# Vulnora v0.48: Bounded Read-Only Endpoint Preflight

## Changes

- Added `vulnora preflight -profile FILE -u URL -active [-fi-canary FILE -fi-marker MARKER] [-timeout 5s]`.
- Performs baseline GET requests only to the approved localhost target and explicitly configured in-scope endpoint paths. No form submissions, SQL or file-read payloads, canary reads, or vulnerability probing.
- Each endpoint is requested at most once; the landing page is also requested once for form field name hints. Redirects are not followed, proxies are disabled, DNS resolution must yield loopback addresses, response size is capped at 64 KiB, and timeout is capped at 15 seconds.
- Reports `reachable_input_hint`, `reachable_input_unverified`, `input_required_unverified` (HTTP 400/422 with missing required input), `authentication_required`, `endpoint_missing`, `redirect_not_followed`, `out_of_scope`, `inconclusive`, or `not_verified`, with explanatory messages.
- Existing `readiness` remains fully offline; `scan` and existing profiles are unchanged. Preflight success does not mean a database driver, application workflow, vulnerability, or actual form operation is verified.

## Usage

```powershell
.\vulnora.exe readiness -profile profiles/php-lab-portable-binding-example.json -u http://127.0.0.1:8080/verification/ -active -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC
.\vulnora.exe preflight -profile profiles/php-lab-portable-binding-example.json -u http://127.0.0.1:8080/verification/ -active -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC
```

Preflight sends only read-only GET requests and does not send the canary marker.

## Validation

- `go test ./...`, `go vet ./...`: passed.
- Windows amd64 executable compilation: passed.
- Mock HTTP tests: GET-only, bounded paths, duplicate fetch reuse, approval requirement, redirect rejection, non-local target rejection, and missing canary.
- Real PHP localhost preflight: file-read endpoint 200 with an input-name hint; SQL endpoint 422 classified as `input_required_unverified`. No vulnerabilities verified by preflight.
- Windows end-to-end user validation: pending.

## Important limitations

The preflight's HTML name matching is a bounded heuristic, not browser-based form validation. The command does not test POST endpoints, authenticated sessions, runtime dependencies, PHP configuration, or vulnerability exploitability. Use a separately approved `scan` to verify vulnerabilities.
