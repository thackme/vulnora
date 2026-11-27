# P389 R2 — Evidence integration (no test rerun)

This patch integrates the saved PHP 8.3.36 FAIL / PHP 8.3.37 PASS upstream regression into Vulnora's offline `evidence-report`. It creates one observation, not a confirmed vulnerability or proof of native memory corruption.

## Apply
Extract from the project root, preserving paths. It changes 2 production Go files and adds 2 tests. All scoped Go tests passed here:
`go test ./tools/r2nativeimport ./internal/assessment -count=1`

## Use from project root in Windows PowerShell
The .diff is a faithful transcript of the user's previously shared console output; it is NOT the original file copied from the Docker container. Treat the output as an operator-supplied report, not cryptographic authentication of the native test.

```
$lab = 'lab/p389-r2-native-safe'
go run ./tools/r2nativeimport `
  -evidence-dir "$lab/evidence" `
  -diff "$lab/evidence/affected-8.3.36-console-transcript.diff" `
  -output p389-r2-native-evidence.json

go run ./cmd/vulnora evidence-report `
  -inputs p389-r2-native-evidence.json `
  -output p389-r2-unified-evidence.json `
  -markdown p389-r2-unified-evidence.md
```

Note: For an existing integrated report, include `p389-r2-native-evidence.json` together with the OTHER real scan report paths in `-inputs`, separated by commas. This source refers to LOCAL PINNED PHP-FPM TEST CONTAINERS, not to a scanned real website. Avoid cross-target promotions.

Input requirements: original nonasan-results.json and both nonasan-*.log. Regenerate the JSON only with validated log summary counts, a recognized upstream test identity, expected versions, and this diff transcript. Bad/missing input fails closed. File SHA256s are for input identification, not for certifying provenance. No network or Docker actions.

Result classification: CVE-2026-129481 worker-lifecycle regression differential observed in isolated lab; ASan UAF NOT ESTABLISHED; RCE NOT ESTABLISHED; vendor patch state NOT ESTABLISHED. R2 native exploitability remains review_required.
