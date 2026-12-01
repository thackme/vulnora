# Disposable PHP lab helpers

All helpers in this directory are for Vulnora's **authorized, loopback-only** PHP fixtures. Do not use these scripts against a public site or non-lab host.

The approval JSON lives outside `lab/` so the PHP built-in web server does not serve it. The file contains **only fixed, non-secret fixture URLs and markers**. It is not a blanket permission to submit files to other targets. The scanner independently enforces the configured approval, exact host/path, authorization flags and request budgets.

## 1. Start the PHP lab

From the repository root, in a dedicated terminal:

Windows PowerShell:
```powershell
& "C:\php\php.exe" -S 127.0.0.1:8080 -t .\lab
```

Windows when PHP is on PATH: `start_lab.bat`; Linux: `sh ./start_lab.sh`.

## 2. Scan R3 uploads and R8 authorization

From another terminal at repository root:

- Windows: `.\lab-tools\run-r3-r8.bat`
- Linux: `sh ./lab-tools/run-r3-r8.sh`

Both helpers use the checked-in `config/r3/loopback-8080.json`, set the disposable fixture authorization gates for R8, and run Vulnora's **automatic** workflow selection. They do not set `-workflow-ids`.

Output: `demo-results/lab-r3-r8.json` and its `-summary.json`, `-summary.md` and `-summary.html` companions.

The R3 test intentionally checks a fixed harmless PHP echo script **only in the owned fixture**. It also checks inert upload acceptance/rejection and retrieval. This is not arbitrary remote code execution on other sites. R8 checks the Alice/Bob disposable document fixtures, not real user accounts.

**R3 repeat-run preflight:** the checked-in launcher refuses to run if an old `vulnora-r3-allowed.txt` or `vulnora-r3-exec.php` proof exists in `lab/upload-vulnerable/received/`. This prevents a stale file from counting as new proof. Stop PHP, then run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab-tools\Reset-R3Lab.ps1 -LabRoot .\lab` from the repository root. The guarded helper removes only matching disposable fixture files, not unexpected content. The launcher does not delete files. The Python harness instead creates a clean disposable copy every run.

## 3. R8 session lifecycle (separate exact target)

- Windows: `.\lab-tools\run-r8-lifecycle.bat`
- Linux: `sh ./lab-tools/run-r8-lifecycle.sh`

This checks the exact `http://127.0.0.1:8080/r8-session-fixture.php` against a disposable login/logout, rotation and replay flow. Output: `demo-results/lab-r8-lifecycle.json` plus its summary formats. It does not use any session cookies supplied by the operator.

## 4. Python automated verification

- Windows: `.\lab-tools\run-python-checks.bat`
- Linux: `sh ./lab-tools/run-python-checks.sh`

The batch script accepts an optional PHP executable path: `.\lab-tools\run-python-checks.bat "C:\php\php.exe"`. The shell script accepts an optional PHP path as its first argument.

The Python helper runs, in order:
1. `lab/vulnora-validation/verify_lab.py` — independent positive/negative controls;
2. `lab/vulnora-validation/scan_lab.py` — real Vulnora scanner against an isolated temporary PHP lab, including R3/R8 approvals;
3. `python3 -m unittest ... test_compare_reports.py` — offline report comparison tests.

Python outputs are under `demo-results/python/`. **R2 native CGI/FPM diagnostics remain separate** from these PHP built-in-server fixtures.

## Inspect proof outcomes

Inspect saved JSON rather than counting workflow executions alone. In particular, check `parameter_assessments` for:
- `r3-generic-upload-policy-bounded` with the `fixed_php_execution_control` parameter and `fixed_script_execution_observed` outcome;
- `r8-controlled-authorization` with `bounded_cross_owner_access_verified`;
- `r8-controlled-session-lifecycle` with the session validation outcome (separate scan).

A completed scan or a fixture-positive response is not a blanket R1–R9 verification claim. Check `skipped_workflows` for exact reasons when these are absent.


## Installed resource defaults

Installed Vulnora automatically resolves the workflow definitions and advisory
intelligence from its own installation. You can override those paths using
`-workflows DIR` and `-advisories FILE` if you need a custom source.

`vulnora plan` lists the installed workflow definitions without network access.
For one workflow, use `vulnora scan -u URL -workflow-ids ID`; the
`-workflows` path is optional. Use `-auto-probes=false` when you intend
to focus on selected workflows rather than also run built-in active probes.

The fixture's R3 upload approval has moved from `lab-tools` into
`config/r3/loopback-8080.json`. An installed Vulnora automatically selects
that file **only** for an exactly matching
`http://127.0.0.1:8080/` target using `-scope path -active -authorize-lab`
and a finite positive `-max-requests` budget. The workflow still checks the
actual multipart form, exact origin/scope, markers and shared budgets. This is
a bounded *lab-specific* approval, not a universal authorization to upload
files to real applications. For other authorized applications or for a different
approval policy, provide `-r3-control-file /path/to/approval.json` explicitly.
The approval JSON describes permitted controls and markers; it is not a file
containing a user-chosen arbitrary upload payload.
