P368 / v0.99.48 original acceptance-path repair

Copy both paths in this archive into your Vulnora repository, overwriting the matching files.

Changed:
- tools/v09948full/live.go: explicitly map modern generic R3 and R4 bounded workflows into the original v0.99.48 Track A live evidence gate.
- tools/v09948full/live_test.go: positive R3/R4 mapping, conservative outcomes, and area isolation regression tests.

Verification performed:
- go test ./tools/v09948full -count=1: PASS
- go test ./... -count=1: PASS
- go vet ./...: PASS
- Linux CLI build: PASS
- Windows amd64 CLI build: PASS
- Existing real PHP R3 retrieval report ingested through original live-evidence gate: PASS

This repair does NOT mark vulnerabilities confirmed or the 31 requirements formally accepted.
No live target retests needed. The separate R2 memory exploitability, R4 gadget-chain exploitability,
PHP-CGI provenance discrepancy, and formal reviewer approval remain pending.

On Windows, after extracting:
  go test ./tools/v09948full -count=1

No need to rerun full suite until next production code change; current suite already passed.
