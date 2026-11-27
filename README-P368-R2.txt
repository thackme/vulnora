P368 R2 CGI active-budget functional repair

Extract at repository root, keeping internal/scanner paths.
Fix: R2 CGI prerequisite GET now obeys both total HTTP and shared active request ceilings, including reserved budget.
Tests: focused R2 CGI budget boundary, existing CGI scanner tests, full Go suite, go vet, Linux and Windows builds.
No native PHP memory exploitability is claimed. Prior R3/R4/R8 passing live evidence remains valid; no repeated network scans.
Windows verify: go test ./... -count=1; go vet ./...; go build -o vulnora.exe ./cmd/vulnora
