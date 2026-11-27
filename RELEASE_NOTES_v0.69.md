# Vulnora v0.69: Offline normalized input inventory

## Purpose
Start the real-world input intelligence phase without adding more DVWA-specific behavior. The new `input-inventory` command converts an existing `scan` report into a deterministic, non-executable inventory of GET and POST input candidates.

## New command

```powershell
.\vulnora.exe input-inventory -report dvwa-session-v068.json -output dvwa-inputs-v069.json
```

The command sends **zero HTTP requests** and does **not** assign vulnerability status, select active workflows, submit forms, infer exploitability or require session secrets. It preserves the source of each discovered input, normalizes endpoints by removing query strings, and merges duplicate GET parameters found in links and forms.

The three decisions are:
- `candidate_only`: GET parameter name resembles an existing operation's input domain. **Not** evidence that the operation can be safely applied or the input is vulnerable.
- `needs_approval`: POST input may change state; requires a reviewed request template and authorization before any assessment.
- `manual_review`: credentials, tokens, uploads, deployment/state-changing paths and unclassified inputs are never auto-assessed.

Candidate operation names are *non-executable hints*. The current version intentionally does not perform automatic binding or execute any tests from this inventory. Session verification, authorization and active workflow execution remain in existing commands.

## Validation
- Go unit tests for merging GET form and query sources, state-changing fields, query-value redaction and separate GET/POST entries.
- Full `go test ./...`, `go vet ./...` and Windows AMD64 cross-build.
- Offline sample input available at `examples/input-inventory/sample-discovery.json`.

## Known limitations
- Name-based categories are only low-confidence hints and not comprehensive semantic application analysis.
- Current scan report does not preserve all HTML field attributes (types, hidden values, required, enctype, submit choices), so the inventory cannot accurately infer side effects or build real-world form submission templates yet.
- This release makes no claim of real-world exploitability, false-positive rate or comprehensive coverage.
