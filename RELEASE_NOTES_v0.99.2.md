# Vulnora v0.99.2 — Runtime evidence (source preview)

- Passive extraction of allowlisted Server API values from already fetched phpinfo-style HTTP 200 HTML responses. No extra HTTP requests, port scans or exploitation attempts.
- FPM/FastCGI and CGI/FastCGI are self-reported SAPI observations, not proof of directly accessible FastCGI services. Missing disclosure is unknown, not absence.
- Existing curated PHP2Shell advisory version applicability is included in unified reporting. Affected versions are potential only; patch/backport status and vulnerable runtime conditions remain unverified. SAPI is not a mandatory prerequisite inferred for either advisory.
- Runtime evidence strips query strings, fragments and userinfo from endpoint references; no response body is exported by the new feature.
- Cross-drive v045 test fixtures copied into t.TempDir, avoiding filepath.Rel across Windows volumes.

## Windows validation

From the project root run `go test ./... -count=1`, `go vet ./...`, and `go build -o vulnora.exe ./cmd/vulnora`.

Start the existing PHP lab: `php -S 127.0.0.1:8080 -t lab`.

Run `./vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -max-pages 5 -advisories intelligence/php-advisories.json -output runtime-v0992.json` (authorized local fixture only). Inspect `php_runtime_evidence` and `advisory_assessments`. If no phpinfo-style page contains Server API, runtime evidence remains absent. The PHP built-in server must not be reported as FPM. Aggregate with `./vulnora.exe evidence-report -inputs runtime-v0992.json -output evidence-runtime-v0992.json -markdown evidence-runtime-v0992.md -html evidence-runtime-v0992.html`.

Source preview: compilation, regression tests and Windows executable rebuild are pending because a Go toolchain is unavailable in the packaging environment.
