# Vulnora v0.88.1: DVWA POST command assessment hotfix

- Fixes hardcoded `Submit=Submit`: extracts the exact case-sensitive submit control name and value from a unique approved DVWA POST form.
- Rejects absent, ambiguous or external form actions.
- Requires actual baseline ping output before any command-separator probes; unprocessed baseline returns `inconclusive` and stops.
- Requires repeated baseline ping evidence. It does not demand identical HTML SHA-256 across pings, since latency varies.
- Updates the PHP DVWA fixture to require `submit=submit` and emit a recognizable ping baseline.
- Adds regression tests for submit field preservation and unprocessed baseline failure.
- Preserves existing CLI and seven-request maximum. No broad exploit capability added.
- Build validation: `go test ./...`, `go vet ./...`, Windows amd64 Go build passed; live DVWA validation remains outstanding.
