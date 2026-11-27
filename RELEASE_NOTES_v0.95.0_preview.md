# Vulnora v0.95.0 preview — validation diagnostics

Source-only preview based on v0.94.0. The Windows executable is not rebuilt.

## Changes

- Introduces an operation-neutral validation diagnostic callback carrying outcome and reason only.
- Reports missing direct canary evidence, failed requests, and endpoint changes as inconclusive instead of negative traversal results.
- Keeps the existing controlled canary scope and request behavior unchanged.
- Adds a scanner regression case for a missing canary and checks that diagnostic reasons are present.
- Classifies document-style parameter aliases in offline inventory for manual review, without widening active testing.
- Adds negative command-fixture regression cases for marker-only and reordered output.

## Verification on Windows

Extract the patch over a copy of the v0.94.0 source directory. With Go 1.23 or newer:

```powershell
go test ./...
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
```

The existing command-injection fixture remains localhost-only. No new command-injection behavior or active parameter selection behavior has been introduced.

The source changes have not been compiled or tested in the authoring environment because a Go compiler is unavailable. Treat this as a preview, not a validated release.
