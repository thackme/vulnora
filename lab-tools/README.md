# PHP fixture maintenance

These helpers are for Vulnora's source-based regression tests and authorized, loopback-only PHP lab.

Start the PHP CLI server from the repository root with `php -S 127.0.0.1:8080 -t lab`. On Windows, use `& "C:\php\php.exe" -S 127.0.0.1:8080 -t .\lab`.

Build the scanner with `go build -o vulnora ./cmd/vulnora` (or `vulnora.exe` on Windows).

For approved R3 repeat checks, the guarded `Reset-R3Lab.ps1` only deletes recognized disposable proof artifacts after verifying their fixture signatures. Preview first:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab-tools\Reset-R3Lab.ps1 -LabRoot .\lab -WhatIf
```

The Python regression harness under `lab/vulnora-validation/` remains the supported fixture verification entry point; R2 CGI/FPM compatibility testing is separate. Do not expose the lab publicly.
