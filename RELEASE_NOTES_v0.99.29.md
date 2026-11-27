# Vulnora v0.99.29 — Cross-platform acceptance

From the project root on each native operating system with Go 1.23 or newer, run `go run ./tools/releasecheck`. The runner checks native host/target architecture, runs full regression tests and vet, builds the native executable, and checks offline JSON, HTML and Markdown generation with a synthetic input filename containing spaces. It verifies the source hash, generator version and absence of confirmed findings. The runner keeps outputs in a unique acceptance directory and records a pass only after all steps succeed. No live targets are contacted by the smoke test. Existing lab integration tests may use local test servers.

A Windows pass does not establish a Linux pass. Preserve both acceptance.json files. The new runner has not been executed in the authoring environment; native acceptance remains pending.
