# Vulnora PHP Laboratory — Standalone Package

This ZIP contains intentionally vulnerable PHP fixtures **for authorized local testing only**. It is separate from the Vulnora scanner and must not be deployed to the public internet.

## Windows

Extract this ZIP to a writable private folder, e.g. `D:\VulnoraLab\vulnora-lab` (not under Program Files). Run `start_lab.bat` from that extracted directory. The launcher requires PHP CLI in PATH or at `C:\php\php.exe`. Stop it with Ctrl+C.

In a separate terminal, run the installed scanner with the trusted lab directory:

```powershell
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-pages 60 -max-requests 240 -max-active-requests 90 -output ".\lab-scan.json"
```

For optional R6/R7 source-attested local-lab verification, set `VULNORA_LAB_DIR` to the extracted `lab` directory; regular scanning does not need a lab path. R1 canary and approved R3/R8 fixture options may need additional flags. R3 fixed-script proof requires a clean upload baseline between repeats.

## Linux

Extract to a writable private directory and run `sh ./start_lab.sh`. For optional source-attested R6/R7 checks, set `VULNORA_LAB_DIR` to its `lab/` child. PHP CLI is required. Never start this intentionally vulnerable lab on a public network interface.

The owned R7 loopback fixture automatically provisions its inert outside-document-root marker if absent in a writable extracted directory; it refuses unexpected existing content. Source attestation and negative controls remain mandatory.

## Distribution

Built deterministically from Git-tracked `lab/`, `lab-tools/`, and the two startup scripts by `python packaging/lab/build_lab_zip.py --output vulnora-php-lab.zip`. This package has no scanner executable; install Vulnora separately.
