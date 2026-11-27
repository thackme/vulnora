P368 — Mutillidae report secret-check false-positive fix

Cause: VULNORA_R8_LIFECYCLE_APPROVED=YES adds a legitimate skipped-workflow reason containing r8-session-fixture.php. Old tests searched fmt.Sprint(report) for the generic word "fixture", incorrectly reporting a cookie leak.

Fix: Use distinctive password/cookie sentinel strings, validate that neither appears in the report, and run positive tests with R8 enabled to cover the previously failing case. Production scanner code is unchanged.

Extract the two test files into the repository preserving directory paths.
Run: go test ./... -count=1
Optional: go vet ./... && go build -o vulnora.exe ./cmd/vulnora

Validation completed here with VULNORA_R8_LIFECYCLE_APPROVED=YES: focused Mutillidae tests, complete Go test suite, vet, Linux and Windows builds all passed.
