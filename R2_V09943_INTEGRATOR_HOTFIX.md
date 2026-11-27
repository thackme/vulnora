# v0.99.43 R2 integrator compatibility hotfix

Fixes `fpm report: json: unknown field "worker_pids"` when using the genuine v0.99.41 FPM evidence report.

- Adds `worker_pids` to the FPM mode JSON input schema without disabling strict JSON parsing.
- Requires the PID list to have the same length as `distinct_workers_observed` and to consist of distinct positive process IDs.
- Adds a regression test for the actual FPM report shape.
- Does not change any evidence reports, vulnerability conclusions, or release acceptance decisions.

Extract ZIP into `D:\EST_Test\EST_3\`, merging its `vulnora` folder. Run `go test ./... -count=1` and `go vet ./...`, then rerun `go run ./tools/r2integrate` with the previous arguments. If an integrity hash fails, regenerate only the affected test evidence from the current fixture and rerun; do not edit hashes manually.
