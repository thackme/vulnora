P366 Batch 6 — explicit bounded active budget for authorized private labs

Files: cmd/vulnora/main.go; internal/scanner/scanner.go; internal/scanner/p366_active_budget_test.go

Apply: Extract into the Vulnora repository root preserving subdirectories.
No rules/workflow definitions are changed. Back up current source if you have local modifications.

New optional CLI setting: -max-active-requests 24
Default remains 20. Values 1..32 accepted; values above 20 require -active,
-authorize-lab, -scope path, an HTTP private IPv4 lab target, and finite -max-requests.
All active workflow handlers and benign reflection use one shared active ceiling.
Fixed-cost authorized workflow reservations remain intact.

Validated locally: go test ./... -count=1; go vet ./...; go build ./cmd/vulnora;
focused fail-closed tests and default=20 / opt-in=24 cap tests.

This is a bounded capacity enhancement, not evidence that all R1-R9 or
XSS exploitability are complete. Run the authorized DVWA scan with -max-active-requests 24
and inspect outcomes; keep original -max-requests 150. No other CLI changes necessary.
