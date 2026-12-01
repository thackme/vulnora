# VULNORA

## Current installation layout (V1 release preparation)

Vulnora Scanner and the intentionally vulnerable PHP training lab are now distributed separately:

- **Scanner:** Windows MSI or Linux DEB/RPM contains the CLI, definitions, configuration, and developer tooling; does not install a writable `lab/` under Program Files or `/opt/vulnora`.
- **Lab:** download `vulnora-php-lab.zip` from the GitHub Actions **Package standalone Vulnora PHP Lab** artifact or an official GitHub Release once published. Extract to a writable *private* directory and launch `start_lab.bat` (Windows) or `start_lab.sh` (Linux). Do not expose the intentionally vulnerable lab to the internet.
- For a source checkout, `lab/` stays in the repository so existing development and regression tests work. The scanner does not expose a `-lab-dir` option. Optional source-attested local-lab checks can use the `VULNORA_LAB_DIR` environment variable; ordinary scans do not need a lab path.
- Example: `vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-requests 240 -max-active-requests 90 -output scan.json`.
- The ZIP is built from Git-tracked sources by `python packaging/lab/build_lab_zip.py --output vulnora-php-lab.zip`; `packaging/lab/README.md` contains the full standalone lab instructions.

The Go module is `github.com/thackme/vulnora`; update imports if you maintain downstream Go integrations.

> Historical walkthrough sections below describe a source checkout and may refer to legacy bundled installer assets. Use the separate lab package for MSI/DEB/RPM installations.

---


## Installation, Lab Scanning and Validation Guide

**For:** Vulnora users on Windows, Linux, or WSL  
**Repository:** `https://github.com/thackme/vulnora`  
**Scope:** building and running the bundled, intentionally vulnerable PHP laboratory on `127.0.0.1`  
**Status:** workflow verified with a fresh Windows clone, successful local scans, and successful GitHub Go CI; specialized checks have bounded laboratory-only evidence.

> **Safety boundary.** All active scanning, upload tests, account-ownership tests, and session tests in this manual are for the included, explicitly authorized **loopback-only** training laboratory. Never expose `lab/` to the internet or aim the R3 approval at a third-party site. The original repository is private; a GitHub account with access is required to clone it until the owner publishes a separate distribution repository.

---

# Contents

1. What comes with Vulnora
2. Requirements and terminal conventions
3. Clone the repository for the first time
4. Update an existing clone using Git pull
5. Test and compile Vulnora
6. Understand the `.bat` and `.sh` helper scripts
7. Start and stop the local PHP lab
8. Run the baseline automatic scan
9. Run the approved R3 and R8 scan
10. Inspect R3/R8 evidence and generated reports
11. Run the Python verification and scanner automation
12. Run Python comparison tests and optional cross-platform checks
13. Troubleshooting and common mistakes
14. Confirmed results from the fresh-clone demonstration
15. Final checklist and command reference

---

# 1. What comes with Vulnora

Vulnora includes the Go CLI, internal scanner and registered operators, installed YAML/JSON workflow definitions, advisory intelligence, profiles, local PHP fixtures, Python automation, and convenience scripts. It omits accumulated build binaries, historical release evidence, previous scan reports, backups, and private local configuration. `main` is the sole maintained source branch.

| Location | Purpose |
|---|---|
| `cmd/vulnora/` | Go CLI entry point |
| `internal/` | Scanner, workflow engine, registered operators, assessment and tests |
| `workflows/` | Vulnerability definitions automatically discovered by Vulnora |
| `intelligence/` | PHP vulnerability advisory catalog |
| `profiles/`, `rules/`, `checks/` | Profile and configuration support |
| `lab/` | Controlled vulnerable and secure PHP fixtures |
| `lab/vulnora-validation/` | Disposable PHP fixture verifier, scanner harness and report comparison |
| `examples/` | Reference workflow/configuration examples; not a replacement for `workflows/` |
| `examples/approvals/r3-local-8080.json` | Reusable, strictly loopback-scoped R3 upload approval |
| `build.bat`, `start_lab.bat` | Windows build and PHP lab launchers |
| `build.sh`, `start_lab.sh` | Linux/WSL build and PHP lab launchers |

**Automatic-first behavior:** a normal scan reads installed definitions from `workflows/`; you do **not** need `-workflow-ids` for general scanning. Specialized state-changing checks must still satisfy approval, target, budget, and applicability conditions.

# 2. Requirements and terminal conventions

For the **Windows procedure** below, install or have available:

- Git (to clone and pull)
- Go (compatible with the version declared in `go.mod`)
- PHP CLI (`C:\php\php.exe` is used in these examples)
- Python 3 (`py -3` launcher)
- PowerShell on Windows

The examples use the following repository directory:

```text
$HOME\Downloads\vulnora
```

Your own installation path can differ. Always run commands from the **repository root**, unless a procedure explicitly says otherwise.

**PowerShell line continuation:** the backtick (`` ` ``) goes at the very end of the line, without spaces after it. Code blocks marked **PowerShell** are not CMD or Bash scripts.

Check installed tools:

```powershell
git --version
go version
& "C:\php\php.exe" -v
py -3 --version
```

**Important:** the PHP lab and the Vulnora scan must run in **separate terminals**; keep the PHP server running during the scan.

# 3. Clone the repository for the first time

Clone the maintained `main` branch of the source repository:

Open **PowerShell**, then run:

```powershell
cd $HOME\Downloads

git clone --depth 1 --single-branch `
  --branch main `
  https://github.com/thackme/vulnora.git vulnora

cd .\vulnora
```

What the flags mean:

| Option | Meaning |
|---|---|
| `--depth 1` | Downloads only the newest commit history needed for the clone |
| `--single-branch` | Checks out only the specified branch |
| `--branch main` | Selects the distribution source branch on this source repository |
| `vulnora` | Name of the new folder on the laptop |

Verify you have the correct branch:

```powershell
git branch --show-current
git status --short
```

Expected branch: `main`. A new untouched clone should have no local changes. If the repository is private, use your GitHub credentials/access method when prompted.

# 4. Update an existing clone using Git pull

**Do not clone again** to pick up corrections or new example files. Update your existing checkout:

```powershell
cd $HOME\Downloads\vulnora

git pull --ff-only origin main
```

This retrieves versioned updates to source files, tests, the R3 approval example and the Windows PHP launcher.

Confirm the approval is now available:

```powershell
Test-Path .\examples\approvals\r3-local-8080.json
```

It should return `True`. `--ff-only` refuses to merge diverging local commits silently. If it reports a conflict or an untracked-file collision, preserve your local work and review `git status` before making changes. Do not force-reset or delete your source tree.

# 5. Test and compile Vulnora

From the repository root, run the Go regression suite:

```powershell
go test ./... -count=1
```

Build the Windows executable:

```powershell
go build -o vulnora.exe ./cmd/vulnora
```

Check that the CLI starts and lists its checks:

```powershell
.\vulnora.exe list
```

You can also build using the provided shortcut:

```powershell
.\build.bat
```

The shortcut **builds only**. Run `go test ./... -count=1` separately when you want test validation. A working executable is not equivalent to the complete test suite passing.

**What happened during the fresh-clone verification:** the initial test suite failed because a historical R2 manifest file had been excluded. The repository test now uses temporary synthetic manifests, so historical release artifacts are not required. The corrected GitHub automated Go build/test workflow then passed. You should pull the latest branch before interpreting your own test run.

# 6. Understand the `.bat` and `.sh` helper scripts

| Script | Windows PowerShell | Linux / WSL | Action |
|---|---|---|---|
| `build.bat` | `.\build.bat` | Not applicable | Compiles `vulnora.exe` |
| `start_lab.bat` | `.\start_lab.bat` | Not applicable | Starts PHP lab on `127.0.0.1:8080` |
| `build.sh` | Not applicable | `bash ./build.sh` | Compiles Linux `./vulnora` |
| `start_lab.sh` | Not applicable | `bash ./start_lab.sh` | Starts PHP lab on `127.0.0.1:8080` |

**Windows PHP path:** `start_lab.bat` tries PHP on your `PATH` and then `C:\php\php.exe`. It also accepts a user-selected executable through `PHP_EXE`:

```powershell
$env:PHP_EXE = "C:\php\php.exe"
.\start_lab.bat
```

**Linux / WSL example:**

```bash
git clone --depth 1 --single-branch --branch main https://github.com/thackme/vulnora.git vulnora
cd vulnora
go test ./... -count=1
bash ./build.sh
# Open a second Linux terminal before starting the server:
bash ./start_lab.sh
```

The Linux build script sets `CGO_ENABLED=0` for its executable build. The two lab launchers bind to loopback only. Do not run `.bat` files as Bash or `.sh` files as PowerShell commands.

# 7. Start and stop the local PHP lab

Open a **second PowerShell terminal**, navigate to your clone, and start the web server using either method.

**Method A: bundled launcher**

```powershell
cd $HOME\Downloads\vulnora
.\start_lab.bat
```

**Method B: direct PHP command**

```powershell
cd $HOME\Downloads\vulnora
& "C:\php\php.exe" -S 127.0.0.1:8080 -t .\lab
```

Visit `http://127.0.0.1:8080/` in a browser. The expected page title is **Vulnora PHP Security Laboratory**, with controlled vulnerable and secure links. Leave the server terminal open; stop it with **Ctrl+C** when finished.

Only one application can bind to `127.0.0.1:8080` at once. If PHP says the port is already in use, stop the existing local server or use the existing running lab rather than starting a second instance.

# 8. Run the baseline automatic scan

In your **first PowerShell terminal** (repository root), run:

```powershell
.\vulnora.exe scan `
  -u http://127.0.0.1:8080/ `
  -scope path `
  -fi-canary r1-fi-canary.txt `
  -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 `
  -active -authorize-lab `
  -max-pages 60 `
  -max-requests 160 `
  -max-active-requests 80 `
  -timeout 10s `
  -output .\baseline-local-scan.json
```

**Purpose:** verify the normal automatic workflow engine, local canary checking, scanner budgets, PHP endpoint discovery, and reporting without the special R3 upload approval.

| Flag | Meaning |
|---|---|
| `-u` | Exact authorized target URL |
| `-scope path` | Limit scanning to the target path scope |
| `-fi-canary` / `-fi-marker` | Configure the known harmless R1 laboratory canary |
| `-active` | Enable applicable active probes |
| `-authorize-lab` | Explicit permission for controlled lab testing |
| `-max-pages` | Maximum crawled pages |
| `-max-requests` | Maximum total HTTP requests |
| `-max-active-requests` | Maximum active probe attempts (high values only allowed on loopback with authorization) |
| `-timeout` | Request timeout |
| `-output` | Path of raw scan JSON; related reports get companion filenames |

Earlier local baseline scans produced different totals as workflows evolved; use the current JSON outcomes rather than fixed finding counts. These are **historical results for this specific lab run**, not exact counts every new environment must reproduce.

# 9. Run the approved R3 and R8 scan

R3 file upload and R8 authorization are state-changing or session-specific tests. They are not automatically authorized just because a vulnerability definition is installed.

## 9.1 Reusable R3 approval

The repository includes this ready-to-use approval file:

```text
examples/approvals/r3-local-8080.json
```

It approves only the fixed `127.0.0.1:8080` training fixture, including inert upload checks, controlled retrieval, and execution of the **fixed harmless PHP marker script**. Do not place this file inside the PHP web root or reuse it against an unrelated application.

Check that it exists:

```powershell
Test-Path .\examples\approvals\r3-local-8080.json
```

## 9.2 Reset only the known R3 lab outputs before repeating

The R3 execution proof requires an HTTP 404 **before upload**. A previous test may have left the inert text proof or fixed harmless PHP echo script in the disposable lab. In that case the next scan must report **inconclusive**: do not relabel stale evidence as confirmed.

Stop the PHP lab before reset. From the repository root run:

```powershell
# Optional preview
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab-tools\Reset-R3Lab.ps1 -LabRoot .\lab -WhatIf
# Remove only verified, known generated fixture files
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\lab-tools\Reset-R3Lab.ps1 -LabRoot .\lab
```

The reset helper checks the exact fixture signatures and file contents, refuses symlinks, and will not delete unexpected files. If your PHP server uses a different **owned Vulnora lab document root**, explicitly provide that path with `-LabRoot`. Restart the PHP server using `start_lab.bat` and rerun the authorized scan; report generation is offline and cannot turn earlier inconclusive source evidence into confirmation. The Python harness uses a disposable lab and already resets its files.

## 9.3 Enable the two R8 fixture approvals

In the **same PowerShell terminal that will run Vulnora**, enter:

```powershell
$env:VULNORA_R8_AUTHZ_APPROVED = "YES"
$env:VULNORA_R8_LIFECYCLE_APPROVED = "YES"
```

These flags approve only the hard-coded local Alice/Bob authorization and session-lifecycle verification fixtures. Setting the variables does not guarantee a workflow will run: its endpoint must be discovered or targeted, and the remaining budgets and other prerequisites must pass.

## 9.4 Run the extended automatic scan

```powershell
.\vulnora.exe scan `
  -u http://127.0.0.1:8080/ `
  -scope path `
  -r3-control-file .\examples\approvals\r3-local-8080.json `
  -fi-canary r1-fi-canary.txt `
  -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 `
  -active -authorize-lab `
  -max-pages 60 `
  -max-requests 240 `
  -max-active-requests 80 `
  -timeout 10s `
  -output .\local-r3-r8.json
```

No `-workflow-ids` is used: the scan is still **automatic-first**. The R3 approval file is passed explicitly, rather than being inferred from its presence on disk.

**Observed in the fresh clone:** scan completed with **23 pages, 86 requests, 55 active probes, 14 executed and 14 skipped workflows, 9 findings and 4 observations**. The new confirmed findings were **controlled PHP upload execution (R3)** and **controlled cross-account authorization violation (R8)**. R3 also produced an inert upload retrieval observation.

**Evidence boundary:** R3 demonstrates execution of one fixed harmless script in the intentionally vulnerable laboratory, not arbitrary remote code execution. R8 demonstrates an Alice/Bob synthetic-document authorization problem, not session hijacking. A successful R8 authorization result alone does not prove that the separate session-lifecycle workflow executed.

## 9.5 Optional: target the dedicated R8 session-lifecycle fixture

If the root page did not discover the session fixture, you can separately exercise the installed lifecycle workflow against the owned fixed endpoint:

```powershell
$env:VULNORA_R8_LIFECYCLE_APPROVED = "YES"

.\vulnora.exe scan `
  -u http://127.0.0.1:8080/r8-session-fixture.php `
  -scope path `
  -active -authorize-lab `
  -max-pages 5 -max-requests 50 -max-active-requests 20 `
  -timeout 10s `
  -output .\r8-session-lifecycle.json
```

This is a **separate optional test**, not a result already proven by the recorded root scan. Read the workflow outcome in its saved JSON; report a skip or incomplete result truthfully.

# 10. Inspect R3/R8 evidence and generated reports

A completed scan with `-output .\local-r3-r8.json` creates:

| Output file | Meaning |
|---|---|
| `local-r3-r8.json` | Raw scan findings, workflow outcomes and diagnostics |
| `local-r3-r8-summary.json` | Offline evidence summary |
| `local-r3-r8-summary.md` | Markdown evidence report |
| `local-r3-r8-summary.html` | Browser-readable HTML evidence report |

Open the HTML report locally:

```powershell
Start-Process .\local-r3-r8-summary.html
```

Inspect the exact R3 and R8 assessment records:

```powershell
$r = Get-Content .\local-r3-r8.json -Raw | ConvertFrom-Json

$r.parameter_assessments |
  Where-Object { $_.workflow -match '^r3|^r8' } |
  Format-Table workflow, parameter, outcome, reason -Wrap

$r.skipped_workflows |
  Where-Object { $_.id -match '^r3|^r8' } |
  Format-Table id, reason -Wrap
```

Look for `fixed_script_execution_observed` in R3's `fixed_php_execution_control` parameter assessment. For R8, inspect the authorization and session-lifecycle workflow IDs separately. **Do not equate "scan completed" with "every optional workflow executed".**

Regenerate a human-readable report from a previously completed scan, without making new HTTP requests:

```powershell
.\vulnora.exe evidence-report `
  -inputs .\local-r3-r8.json `
  -output .\local-r3-r8-offline.json `
  -markdown .\local-r3-r8-offline.md `
  -html .\local-r3-r8-offline.html
```

# 11. Run the Python verification and scanner automation

All following commands run from the repository root. The scripts create their own **temporary loopback PHP document root**, so you do **not** need the persistent `8080` server for them. They do not read the persistent R3 approval file because they allocate an ephemeral port and generate a matching approval for that port.

## 11.1 Verify PHP positive and negative fixtures

```powershell
py -3 .\lab\vulnora-validation\verify_lab.py `
  --php "C:\php\php.exe" `
  --output .\demo-results\harness\fixture-controls.json
```

The verifier checks controlled PHP behaviors including R3 allowed/rejected upload, retrieval and fixed-script execution, plus R8 anonymous denial, login, synthetic cross-owner access, and the secure negative. It also tests R1, R2 multipart handling, R4, R5, R6, R7 and R9.

**Expected evaluation:** **zero failed controls**. Separate real R2 CGI/FPM runtime exploitability is explicitly **blocked**, not passed, in this fixture verifier. A missing PHP SQLite extension may also block the SQL fixture rather than prove it passed.

## 11.2 Run the automated scanner harness

```powershell
py -3 .\lab\vulnora-validation\scan_lab.py `
  --php "C:\php\php.exe" `
  --vulnora .\vulnora.exe `
  --output-dir .\demo-results\harness `
  --max-requests 240 `
  --max-active-requests 80
```

The harness creates a disposable lab, launches PHP on a free loopback port, builds a port-specific R3 approval file, enables R8 approvals for its scanner subprocess, runs Vulnora, extracts actual detection evidence, and generates offline reports. It does **not** silently upgrade positive lab controls into scanner-confirmed vulnerabilities.

Key outputs:

| File | What it records |
|---|---|
| `demo-results/harness/p387-scan.json` | Actual Vulnora scan |
| `demo-results/harness/p387-detection-matrix.json` | Positive/negative fixture URL detection comparisons |
| `demo-results/harness/p387-diagnostics.json` | Scan status, scanner errors, skipped workflows |
| `demo-results/harness/p387-report.html` | HTML evidence report |
| `demo-results/harness/p387-report.json` | Offline normalized evidence summary |
| `demo-results/harness/p387-scan-stdout.txt` | Preserved scanner console output |

Check the console line **`R3 scanner-side fixed PHP execution proof:`**. The word `verified` means a fixed, bounded scanner proof was recorded for that disposable fixture. A missing or inconclusive proof must be reported as such. Confirm R8 authorization and lifecycle by their exact workflow entries in the JSON.

## 11.3 Run the Python report-comparison tests

```powershell
py -3 -m unittest discover `
  -s .\lab\vulnora-validation `
  -p "test_compare_reports.py" `
  -v
```

These Python unit tests check that report comparison recognizes meaningful changes such as CVSS, risk classification, evidence and observations while normalizing only ephemeral `127.0.0.1` port numbers.

# 12. Run Python comparison tools and optional cross-platform checks

The repository's Python scripts have different roles. **Do not run each `.py` file with no arguments**; several are offline processors that require source reports and target output paths.

| Script | Normal use |
|---|---|
| `lab/vulnora-validation/verify_lab.py` | Runs independent controlled PHP fixture tests |
| `lab/vulnora-validation/scan_lab.py` | Starts a disposable PHP lab, scans it and generates evidence |
| `lab/vulnora-validation/test_compare_reports.py` | Python `unittest` checks for comparison accuracy |
| `lab/vulnora-validation/compare_reports.py` | Compares **two** previously generated compatible offline evidence reports |
| `tools/Compare-P391-LiveScans.py` | Compares two native-platform passive scans from the same target |
| `tools/Summarize-FrozenMentorEvidence.py` | Summarizes a preexisting frozen mentor evidence directory |
| `tools/promote_mutillidae_r3_finding.py` | Narrow offline R3 reclassification only when fully attested real-lab evidence exists |

For actual Windows/Linux offline report parity, create both reports using the same saved scan JSON (one report generated on each platform), then run:

```powershell
py -3 .\lab\vulnora-validation\compare_reports.py `
  .\path\to\windows-report.json `
  .\path\to\linux-report.json
```

The comparison **does not** prove native runtime equivalence, exploitation, or two-platform scanning just because two JSON reports match. Do not pass unrelated scan outputs or substitute raw scan JSON if the script expects evidence-report summaries.

# 13. Troubleshooting and common mistakes

| Symptom | Likely cause | Correct action |
|---|---|---|
| `git clone` says authentication failed | Private repository, lacking access | Authenticate to GitHub with permitted credentials / Git Credential Manager |
| `git pull --ff-only` cannot merge | Local changes diverged | Check `git status`; preserve local work rather than force-resetting |
| `go` or `php` not recognized | Tool not installed or not on `PATH` | Check versions; for Windows PHP use `C:\php\php.exe` or set `PHP_EXE` |
| Initial `go test ./...` failed on `release/...p139.json` | An earlier source revision depended on historical evidence | Pull the latest tracked branch and rerun the tests |
| PHP cannot bind to port `8080` | An existing server already occupies the port | Stop the old local server; keep one lab server on this port |
| R3 approval path not found | Checkout not pulled or command run outside root | `git pull --ff-only`; `Test-Path .\examples\approvals\r3-local-8080.json` |
| R3 workflow skipped | Missing `-active`, `-authorize-lab`, R3 file or discovered multipart form, or insufficient budget | Check `skipped_workflows` reasons, exact loopback origin, and remaining request budget |
| R3 repeat inconclusive | Prior fixed upload file already exists | Stop PHP, delete only the two known test files and restart |
| R8 authorization skipped | R8 approval missing, target fixture not discovered, or authentication context supplied | Set `VULNORA_R8_AUTHZ_APPROVED=YES` in scanner terminal and inspect skips |
| R8 session lifecycle not observed | Dedicated fixture endpoint not discovered from the root page | Use the disposable Python harness or separately target the exact loopback fixture |
| Python harness cannot start PHP | Wrong `--php` path | Use the actual PHP CLI path and verify it with `& "C:\php\php.exe" -v` |
| Python verifier says SQLite blocked | `pdo_sqlite` extension unavailable | Enable PHP SQLite support; do not count blocked controls as passing |
| No HTML report found | Scan failed before offline reporting, or wrong output directory | Check scan status and output path; run `evidence-report` on completed JSON |

**Reporting rule:** a `confirmed` finding in a controlled fixture shows the specific bounded effect written in its evidence. It does not validate arbitrary PHP targets, all CVEs, or complete R1-R9 acceptance.

# 14. Confirmed results from the fresh-clone demonstration

The following are actual Windows installation and lab-scan results, not guaranteed benchmarks:

| Metric | Baseline automatic scan | Approved R3 + R8 scan |
|---|---:|---:|
| Scan status | Completed | Completed |
| Pages crawled | 23 | 23 |
| HTTP requests | 62 | 86 |
| Active probes | 39 | 55 |
| Executed workflows | 12 | 14 |
| Skipped workflows | 16 | 14 |
| Findings | 7 | 9 |
| Observations | 3 | 4 |

The extended scan produced these additional controlled findings:

- **R3:** `Controlled PHP upload execution verified` at `upload-vulnerable/upload.php`, plus an observation of inert-upload retrieval.
- **R8:** `Controlled cross-account authorization violation in owned PHP fixture` at `r8-authorization-vulnerable.php`.

Both scans generated raw scan JSON plus summary JSON, Markdown, and HTML. The repository's GitHub Go test/build workflow also passed after the self-contained R2 test fixture correction. **The Python script outputs and dedicated R8 lifecycle result have not been supplied in this conversation, so this manual provides their commands and validation criteria without claiming those runs passed.**

# 15. Final checklist and command reference

Use this checklist before calling a new laptop installation verified:

- [ ] The source branch is cloned successfully, or an existing checkout is updated with `git pull --ff-only`.
- [ ] `go test ./... -count=1` passes on the corrected checkout.
- [ ] `.\build.bat` creates `vulnora.exe`, and `.\vulnora.exe list` works.
- [ ] `.\start_lab.bat` starts the loopback PHP lab on port `8080`.
- [ ] A baseline automatic scan completes and writes all four report formats.
- [ ] The reusable R3 approval file is present outside the web root.
- [ ] The extended R3/R8 scan records bounded R3 execution and R8 authorization findings with explicit approval.
- [ ] R8 session-lifecycle outcome is inspected separately (executed, skipped, or inconclusive).
- [ ] `verify_lab.py` reports zero failed PHP fixture controls.
- [ ] `scan_lab.py` generates a detection matrix, diagnostics and HTML report.
- [ ] `test_compare_reports.py` unit tests pass.

**Essential one-screen sequence (Windows)**

```powershell
# One-time clone
cd $HOME\Downloads
git clone --depth 1 --single-branch --branch main https://github.com/thackme/vulnora.git vulnora
cd .\vulnora

# For subsequent updates (not necessary immediately after cloning)
git pull --ff-only origin main

# Tests, build and inventory
go test ./... -count=1
.\build.bat
.\vulnora.exe list

# Run the lab in a separate terminal: .\start_lab.bat
# In the original terminal:
$env:VULNORA_R8_AUTHZ_APPROVED = "YES"
$env:VULNORA_R8_LIFECYCLE_APPROVED = "YES"
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path `
  -r3-control-file .\examples\approvals\r3-local-8080.json `
  -fi-canary r1-fi-canary.txt -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 `
  -active -authorize-lab -max-pages 60 -max-requests 240 `
  -max-active-requests 80 -timeout 10s -output .\local-r3-r8.json
```

**References:** [GitHub source branch](https://github.com/thackme/vulnora/tree/main) · [Reusable R3 approval](https://github.com/thackme/vulnora/blob/main/examples/approvals/r3-local-8080.json) · [GitHub CI checks](https://github.com/thackme/vulnora/actions)

## Verified V1 laboratory coverage (December 2026)

In the authorized PHP lab at `http://127.0.0.1:8080/`, bounded findings have been demonstrated for R1 and R3–R9. The R7 outside-document-root verifier is automatically selected for this exact approved loopback fixture; its 15-request source-attested proof is not a generic traversal exploit against other websites. R6 remains workflow-driven with source-attested SQLite controls. R2 CGI/FPM compatibility and runtime CVE exploitability have separate evidence requirements; the PHP CLI server alone cannot confirm them.

Before repeating an R3 demonstration, remove only the known disposable proof files with `lab-tools/Reset-R3Lab.ps1`, then check the approved retrieval and execution URLs return HTTP 404. Scans generate raw JSON and companion summary JSON, Markdown, and HTML.

The maintained checkout is `main`. No changes need to be duplicated onto an additional release-source branch.


---

## Managed Windows and Linux installation (developer/test mode)

The maintained GitHub branch is `main`. The full installers install missing Git/Go/Node.js/npm/npx/Python/PHP prerequisites (using supported system package managers and asking approval for system changes), clone a managed copy of the source, install the pinned Playwright npm package and managed Chromium, run `go test ./... -count=1`, and build Vulnora. A private repository requires normal GitHub authentication through Git.

**Windows PowerShell**: Save the repository's `install.ps1` and execute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Mode Full
```

The default per-user installation is `%LOCALAPPDATA%\Programs\Vulnora`; PATH is added to the user environment. Use `-InstallDir` for a custom path. `-Yes` accepts the installer requests to install missing system dependencies via winget; without it the installer asks before those changes.

**Linux** (Debian/Ubuntu/Fedora with supported package managers):

```bash
sh ./install.sh --mode full
```

The default managed location is `~/.local/share/vulnora` (or `$XDG_DATA_HOME/vulnora`), with a symlink under `~/.local/bin/vulnora`. Use `--install-dir PATH` for a custom location or `--yes` to approve supported package installation steps. The Linux installer asks before modifying system Chromium libraries. If the distro package manager cannot provide a compatible Go or Node runtime, the installer fails with an actionable error rather than claiming success.

After a completed installation:

```text
vulnora version
vulnora doctor -full
vulnora check-update
vulnora update
```

`doctor` verifies the scanner's installed workflow, intelligence, rule, and profile assets. `doctor -full` additionally checks developer dependencies and Playwright Chromium. `check-update` uses the authenticated managed checkout's `origin/main` Git ref; the main branch contains development changes, not a signed stable release feed. `update` runs the installer again, validates the Go suite and browser environment, refreshes managed assets, and preserves custom data outside installed application assets.

The standard `scan` command locates installed workflows, intelligence, checks, and rules relative to the executable when they are absent from the current working directory. An explicit flag can still override the installed path. Existing source-folder scans work without an installer.

**Important limits:** These are initial source-based installers, not signed Windows MSI/MSIX or Linux DEB/RPM packages. A Windows update to a running `vulnora.exe` may finish replacing the executable after the command exits. System package upgrades are outside Vulnora's atomic rollback boundary. Full native installer tests on a clean Windows and Linux machine are required before declaring the installation flow production-ready.
