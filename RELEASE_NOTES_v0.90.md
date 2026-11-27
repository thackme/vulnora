# Vulnora v0.90: Safer GET workflow targets and HTTP request ceiling

## Changes

- **FI target selection:** When the operator's `-u` URL explicitly provides a recognized file-path query parameter (for example `?page=home.php`), the `fi-canary` workflow tests that exact URL and parameter exclusively. Other discovered URLs are not selected for this workflow. When the original URL has no recognized file-path parameter, safe discovered candidates remain eligible, preserving earlier DVWA discovery behavior.
- **Unsafe query controls:** Scan traversal, selected workflow targets, redirects, and HTTP transport reject query controls such as `do=toggle-security`, `do=toggle-hints`, `do=toggle-enforce-ssl`, and `action=delete...`. Such URLs can still be documented through unrelated discovery mechanisms, but are not requested by the updated scanner.
- **`-max-requests N`:** New optional `scan` flag sets a hard ceiling for total HTTP dispatches including redirects, crawl, rules, and workflow operations. `0` preserves prior unlimited behavior. Exceeding the cap produces a `partial` report with an explanatory error. `-max-pages` continues to limit only crawled HTML pages.
- No changes to the specialized DVWA verification commands, browser Playwright runner, or reporting JSON schemas.

## Regression checks

- Go tests: `go test ./...` passed.
- Go vet: `go vet ./...` passed.
- Windows AMD64 executable compiled with `CGO_ENABLED=0`.
- Added regression checks covering unsafe `toggle-*` URL exclusion, exact FI target selection, rejected unsafe operator target, and the overall request ceiling.
- **Live Mutillidae II result is not yet verified for v0.90.**

## Mutillidae retest

```powershell
.\vulnora.exe scan `
  -u "http://192.168.189.133/mutillidae/index.php?page=home.php" `
  -scope path -max-pages 1 -max-requests 12 `
  -workflows .\workflows -workflow-ids fi-canary `
  -active -authorize-lab -auto-probes=false `
  -fi-canary vulnora_portability_canary.txt `
  -fi-marker VULNORA_MUTILLIDAE_FILE_PROOF_2026 `
  -output .\mutillidae-fi-v090.json
```

Expected: finding URL is exactly the operator-supplied `index.php?page=home.php` URL; no GET requests to `do=toggle-*`; `requests_total <= 12`. The observed canary marker and finding are dependent on the user's running lab application.
