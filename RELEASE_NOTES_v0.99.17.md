# v0.99.17 — PHP runtime policy and local diagnostic evidence

Adds defensive interpretation of observed unlimited memory limits and disabled CGI redirect guards without promoting configuration observations to vulnerabilities. Missing and ambiguous settings remain unassessed. Includes an operator-run, CLI-only PHP diagnostic with a fixed 4096-byte ordinary allocation, local memory policy review and explicit CGI deployment limitation. This is not an exploit or an OOM test. The diagnostic emits a JSON source report compatible with evidence-report.

Windows: run `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora`. Run `php .\tools\runtime-local-review.php` and save output as UTF-8 JSON (without BOM). Aggregate it separately from the remote scan. Never deploy the diagnostic as a web endpoint.

R2 remains open: operational memory failure handling, actual web worker state, multipart/session behavior, CGI deployment configuration and argument handling require independent evidence; the benign allocation is not validation of those conditions.
