# Vulnora clean source extraction

This script constructs a **new sibling project** from the **current local Vulnora checkout**. It does not use the earlier uploaded snapshot and does not alter your frozen release. It copies the main Go code, declarative definitions, supporting resources, lab files, and selected scripts while intentionally excluding `release`, historical evidence, caches, databases, binary artifacts, and known secret-like filenames.

From PowerShell, extract this kit anywhere and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Create-CleanVulnora.ps1 `
  -Source "D:\EST_Test\EST_3\vulnora" `
  -Destination "D:\EST_Test\EST_3\vulnora-clean"
```

It creates `D:\EST_Test\EST_3\vulnora-clean`, runs `go test ./... -count=1`, and builds `dist\vulnora.exe` from the copied source. Destination must not exist; script refuses to overwrite. If a test/build fails, **do not use this clean copy as the release source**. Inspect missing dependency files and keep your original untouched.

The `.gitignore` excludes generated files. You must **manually inspect the entire clean copy for credentials, tokens, private data, and sensitive test fixtures before publishing**. Name-based filtering cannot guarantee that secrets embedded in source or JSON are absent. Any intentionally vulnerable PHP fixture should be labeled as lab-only, not presented as production-safe.

Do not upload the `dist/` binary or the historical evidence folder to the public source repo. The frozen release archive is separate and should not be replaced by the newly compiled build without its own gate.

## Git after review

```powershell
cd D:\EST_Test\EST_3\vulnora-clean
git init
git status --short
git add .
git diff --cached --stat
git diff --cached --check
# Inspect staged files and scan for secrets before committing.
git commit -m "Prepare clean Vulnora source and PHP lab"
# Add a remote and push only after confirming public/private visibility and reviewing the staged content.
```

**Note:** Some R2 Docker files or command-line runtime assets may be located outside the standard source directories. If the clean-copy build succeeds, verify the R2 lab separately before deciding which safe Docker configurations to include in Git. Keep vulnerable PHP binary/runtime distributions out of source control unless licensing and policy explicitly allow them.
