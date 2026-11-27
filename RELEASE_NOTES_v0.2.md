# Vulnora v0.2: Core Engine Improvements

This update is built from the original Vulnora v0.1 project and preserves the existing CLI commands and JSON rule format.

## Changes

- Normalize empty URL paths to `/`, remove fragments, and avoid duplicate crawled URLs.
- `-max-pages` now limits **crawled pages only**; rule-specific HTTP probes are accounted for separately.
- New structured report fields: `status`, `stats`, `rule_checked_urls`, `technologies`, `endpoints`, and `forms`.
- Recognize basic PHP/ASP.NET technology indicators via response headers, cookies, and crawled file extensions. These are heuristics, not proof of an underlying runtime.
- Discover query-string parameters from links and fields from simple HTML forms (without submitting forms).
- Mark a scan `failed` when no crawl page succeeds, or `partial` when errors occur during a nonempty crawl.
- Added regression tests for request counts, deduplication, form extraction, technology evidence, and failure status.

## Limitations

- Form extraction uses lightweight HTML matching, not a full HTML5 parser. It does not execute JavaScript.
- The scanner does not submit forms, try payloads, exploit vulnerabilities, or authenticate.
- `RuleChecked` lists rule endpoints inspected. `Checked` lists crawl pages. A rule request may still be made after the page limit is reached.
- JSON rules still only perform response text/header matching. Their findings are `potential`, not verified vulnerabilities.
- Out-of-scope redirects are not followed, but a response to an out-of-scope redirect is not analyzed.
- Use only on websites you are authorized to test. Be aware that crawling links can trigger server-side actions on poorly designed applications.

## Windows

In PowerShell, inside the extracted `vulnora` directory:

```powershell
go test ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe list
.\vulnora.exe scan -u http://127.0.0.1:8080 -max-pages 10 -timeout 30s -output report.json
```

`go.mod` still contains a placeholder GitHub username. There is no need to change it for local builds and tests. Replace it when preparing for publication, and update imports consistently.
