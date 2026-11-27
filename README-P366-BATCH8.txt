P366 BATCH 8 — Contextual Reflection / Authentication Verification Gate

Apply at your Vulnora repository root (replace the paths below):
 internal/scanner/scanner.go
 internal/scanner/p366_batch8_context_test.go

Build: go build -o vulnora.exe ./cmd/vulnora
Run tests: go test ./... -count=1

Changes:
- Automatic benign reflection probe uses a unique marker plus inert <vulnora-check> HTML metacharacters (no scripts, no event handlers).
- Reports whether markup was reflected literally, escaped, or indeterminate, without leaking response bodies or marker values.
- All reflected-input findings remain potential; this is NOT browser/JS XSS execution confirmation.
- Existing explicit session-verification path is preserved. Successful verification continues to set authenticated_verified_with_cookie with no diagnostics; unsuccessful verification reports metadata-only details.

For real authenticated verification, add BOTH flags to your EXISTING command, using an in-scope protected URL and non-secret page marker that is visibly present ONLY for authenticated requests:
 -session-verify-url "http://192.168.28.130/dvwa/vulnerabilities/xss_r/" `
 -session-verify-marker "YOUR_VERIFIED_AUTH_ONLY_MARKER" `
Choose a true authenticated-only exact marker by checking the logged-in page yourself; don't guess or use a marker on the public login page.

Live DVWA and other PHP deployment checks are pending. P366 is not closed.
