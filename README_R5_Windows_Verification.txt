Vulnora v0.99.48 R5: Windows CMD separator runtime verification

Extract into your repository parent directory to merge vul​​nora/internal/dvwacmd.
Changed files:
- internal/dvwacmd/command.go
- internal/dvwacmd/windows_separators_test.go

Fix: Baseline ping determines Windows CMD vs POSIX dialect.
Windows probes: harmless & echo marker and && echo marker.
POSIX probes: harmless ; echo marker and && echo marker.
Two independent markers and repeatable baseline still required.
Unknown or missing baseline fails closed, no active probes sent.
Always 7-request maximum, no raw body/cookies output.

Validate on complete user checkout:
go test ./... -count=1
go vet ./...

Then re-run the existing v09948real runner with your established lab credentials and flags; inspect help via go run ./tools/v09948real -h.

R4 assessment remains source_candidate pending user-controlled cache review.
