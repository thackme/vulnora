# v0.99.48 R2/R9 read-only deployment reconciliation

1. Copy `Collect-PHPRuntimeSignals.ps1` to your Windows XAMPP machine.
2. Execute `./Collect-PHPRuntimeSignals.ps1 -XamppRoot C:\xampp -Output .\v09948-r2-r9-runtime-signals.json`.
3. Copy JSON back to the Vulnora development machine.
4. Run `go run ./tools/v09948r2r9 -inventory .\v09948-r2-r9-runtime-signals.json -guest .\v09948-mutillidae-validated.json -output .\v09948-r2-r9-review.json`.

The `-guest` evidence must have been collected by the existing `v09948mutauth` tool, which performs an unauthenticated guest PHPinfo check. No new network requests or browser content collection occurs here. This tool does not replace CVE advisory/fixed-range correlation. Keep `review_required` until deployment SAPI/version, CGI argument exposure/native preconditions, effective Apache configuration, and 31/31 acceptance are reconciled.
