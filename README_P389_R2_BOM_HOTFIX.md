# P389 R2 Native Evidence Import: Windows UTF-8 BOM Hotfix

Cause: Windows PowerShell 5.1 writes a UTF-8 BOM into `evidence/nonasan-results.json` when using `Set-Content -Encoding UTF8`. Go `encoding/json` rejects the initial BOM, hence `invalid character \ufeff looking for beginning of value`.

Changes: `tools/r2nativeimport/main.go` strips only an optional leading UTF-8 BOM from the JSON data. `main_test.go` adds a matching regression test. Original evidence bytes, logs, diff and SHA-256 calculation remain unchanged. This does not change vulnerability classification.

Extract into Vulnora repo root, preserving paths. Run:

```powershell
go test ./tools/r2nativeimport ./internal/assessment -count=1
go run ./tools/r2nativeimport `
  -evidence-dir lab/p389-r2-native-safe/evidence `
  -diff lab/p389-r2-native-safe/evidence/affected-8.3.36-console-transcript.diff `
  -output p389-r2-native-evidence.json
go run ./cmd/vulnora evidence-report `
  -inputs p389-r2-native-evidence.json `
  -output p389-r2-unified-evidence.json `
  -markdown p389-r2-unified-evidence.md
```

No PHP/Docker retesting needed. If importer next rejects the logs or diff, that represents a distinct evidence validation problem; report that error rather than relaxing the gate.
