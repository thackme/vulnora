# Vulnora v0.84: Controlled DVWA SQL Evidence Comparison

## Scope
This release addresses one validated project requirement: evidence-based PHP SQL injection assessment on the user's isolated DVWA Low and High installations. No JavaScript/API/browser development was added. Existing v0.83 commands and tests are retained.

## New command
`vulnora dvwa-sql-compare -u http://192.168.189.128/dvwa/ -expected-security low|high -cookie-env VULNORA_SESSION_COOKIE -authorize-lab -active -output REPORT.json`

- Reads `PHPSESSID=...; security=...` from the named environment variable; never accepts the cookie directly on CLI flags.
- Restricts target to a private/loopback IPv4 HTTP host and the `/dvwa/` application root.
- Verifies authenticated settings page and **actual** security level before testing and again afterward.
- Verifies the SQL page exposes an approved GET form with an `id` input.
- Sends exactly four fixed, bounded GET controls (`baseline`, `truth`, `falsity`, `missing`). Two additional security verification GETs and one SQL form-verification GET make seven requests in a successful run.
- Compares captured first-name result records with `known == true` and `false == missing` semantics using SHA-256 and record counts.
- Exports only redacted status, request counts, response digests, and semantic evidence. It does not export session secrets, full responses, or payloads.
- Classifies a matching differential as `observed`, a nonmatching differential as `not_demonstrated`, and unsupported/failed verification as `inconclusive` or `not_assessed`. It **never** silently upgrades a differential to confirmed vulnerability or broader exploitability.
- Does not perform SQL data extraction, schema enumeration, or state-changing exploits.

## Validation
- Regression suite: `go test ./...` passed.
- Static checks: `go vet ./...` passed.
- Cross-compiled: Windows AMD64 executable.
- Added loopback HTTP integration tests: Low positive, High negative, security change after controls, missing authorization, target validation, cookie validation.
- Real DVWA Windows execution: **not yet tested with this release**. The user's earlier manual Low and High results were `[1,1,0,0]` and `[1,0,0,0]`; this version's fixture tests replay those relationships.

## Limitations
- Explicit DVWA-only comparison, not automatic arbitrary PHP SQLi scanning.
- Supported form: GET parameter `id` and `Submit=Submit`, using the quoted boolean control strategy validated in the user's specific DVWA installation.
- PHP session cookie must remain valid throughout. Do not paste it into chat or terminal history. Invalidate any previously exposed session.
- Not a confirmed vulnerability finding until independent exploitation criteria and repeatability are agreed and tested.
- JavaScript, browser-assisted crawling, and generic API assessment remain deferred.
