# Vulnora v0.89: Optional browser-side XSS verification

Scope: focused DVWA browser XSS execution proof, plus compatible offline evidence-report ingestion. Built on v0.88.1; no generic JavaScript/API crawler or wider exploit engine.

Changes:
- Added optional `tools/dvwa-xss-browser.mjs` (Node.js + Playwright Chromium; separately installed).
- Browser validates `PHPSESSID` session and `security=low|high` before/after testing, uses a private IPv4 `/dvwa/` root only, and blocks external or mutating requests.
- Two independent unique DOM attribute markers and clean baseline/repeat controls; browser execution can produce a source-classified confirmed lab XSS finding.
- Go `evidence-report` recognizes browser-runner JSON evidence distinctly as `source_reported_playwright_browser_automation`, verifies the security and four-control fields, and preserves findings vs scoped negatives.
- Existing Go scanners, v0.88.1 POST command verifier, profiles and workflow operations unchanged.

Checks: `go test ./...`, `go vet ./...`, Windows AMD64 Go build, Node syntax and input-gating tests passed. Live Playwright/DVWA Low/High confirmation remains pending.

See `DVWA_V089_WINDOWS_TEST.md` for the steps and limitations.
