# Vulnora v0.99.35

## General application compatibility / reporting
- Offline per-source GET/POST form and assessment counts, without inferring execution or compatibility.
- Consolidate identical CVE decisions for the same target while preserving all source filenames and references.
- Do not collapse conflicting CVE observations for the same target.
- Improve HTML A4 printing with compact advisory blocks and wrapping URLs.
- Preserve the original advisory evidence observations and their counts; aggregation affects only the summary review.
- No active probes or HTTP requests added.

## Verify
`go run ./tools/releasecheck` then run `evidence-report` against the two previously generated runtime reports. Confirm 22 grouped CVE rows and both source filenames.
