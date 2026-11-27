# Dependency demonstration

This is an **optional** workflow directory. The normal `workflows/` directory is unchanged.

The `fi-canary` workflow provides `controlled_file_read` only when the controlled
canary is verified. `dependent-observation` requires that capability, and thus is
skipped if the canary is not verified or active testing is disabled. The dependent
workflow merely observes the page and is **not a second exploit or a chain**.

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/fi/ `
  -scope path -active -fi-canary canary.txt `
  -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -workflows examples/dependencies -output dependencies.json
```
