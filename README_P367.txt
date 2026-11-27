Vulnora P366/P367 consolidated repair and offline regression checkpoint — 2026-11-26

Fix: R4 local approved POST JSON now accepts a UTF-8 BOM (Windows PowerShell 5.1 default for Set-Content -Encoding UTF8), in parity with the R3 upload approval path. No change to authorization, scope, marker validation, or the three fixed inert R4 controls.

Modified files:
 internal/scanner/scanner.go
 internal/scanner/p366_r4_post_controls_test.go

How to apply: extract over your current source tree, replacing these exact two files. Do not delete other files or workflows.

One-time verification (PowerShell at repo root):
 go test ./... -count=1
 go vet ./...
 go build -o vulnora.exe ./cmd/vulnora

Completed in the assistant's Linux environment:
 - Focused R3/R4 tests: PASS
 - Entire Go test suite: PASS
 - go vet ./...: PASS
 - Linux/amd64 CLI compile: PASS
 - Windows/amd64 cross-compile: PASS (not runtime-executed on Windows)

Existing user-provided live integrations already demonstrated:
 - R3 generic bounded upload (2 safe POST requests, policy_controls_observed)
 - R4 generic bounded deserialization (3 safe POST requests, observed)
 - DVWA SQL/command/reflection and verified-cookie access
 - FPM observable and PHP-CGI posted reports each completed with 6 SQL POST controls, 0 scan errors

Not yet proven / NOT signed off:
 - Full R1–R9 positive/negative/edge-case and exploitability acceptance
 - All four PHP runtime deployments tested end-to-end on current patch
 - PHP-CGI deployment-summary discrepancy (blocked attempt versus successful detailed scan)
 - Windows native runtime tests (Windows build succeeded, native runtime still needed)
 - v0.99.49, v0.99.50 and formal 31/31 acceptance

Do not run the same DVWA or R3/R4 live positive tests again unless a specific regression demands it.
