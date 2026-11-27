Vulnora v0.99.49 — P373 + P374 consolidated patch

Extract the internal/ tree into the existing Vulnora repository.
Files: 3 updated Go files + 2 new regression test files.
No changes to installed workflows, scan budgets, target authentication,
or existing 31 requirement approvals.

P373: confirmed source severity is preserved, but report risk basis
no longer implies demonstrated exploitability for not_established effects.
P374: case/whitespace-insensitive NVD Rejected status handling in
Evaluate and CatalogSnapshot. Discovered rejected records remain stored
for provenance but are excluded from assessments.

Run from project root (CMD wrapper avoids local PowerShell Go flag parsing issues):
 cmd /c "go test ./internal/assessment ./internal/advisory -run TestV09949P37 -count=1"
 cmd /c "go test ./... -count=1"
 go vet ./...

Verified locally: focused tests, full Go test ./..., go vet ./...,
Windows amd64 cross-build all passed.

No claim is made that these tests validate live NVD service availability,
all vendors' CVE ranges, or a formal release signoff.
