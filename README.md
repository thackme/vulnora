# Vulnora — PHP vulnerability assessment CLI

Vulnora is a Go-based command-line PHP security assessment utility. It discovers applicable installed YAML and JSON workflows, uses registered Go operators for bounded checks, and reports confirmed findings, potential findings, observations, and skipped or inconclusive checks.

> **Authorized use only.** `lab/` includes intentionally vulnerable PHP teaching fixtures. Bind labs to loopback and never deploy them publicly. Active uploads, cross-account checks and other state-changing verifications require their separate approvals.

## Complete installation and scanning manual

For step-by-step Git clone/pull, Windows/Linux builds, loopback PHP lab startup, baseline and approved R3/R8 scanning, all report commands, Python verification harnesses and troubleshooting, see **[Installation and Testing Manual](docs/INSTALLATION_AND_TESTING.md)**.

## Prerequisites

- Go toolchain compatible with `go.mod`
- PHP CLI for the local PHP lab
- Python 3 for optional automated lab verification
- Docker Engine/Desktop for optional CGI and FPM fixture deployments
- Node.js/Playwright only for optional browser verification

## Build on Windows

```powershell
git clone https://github.com/YOUR-ACCOUNT/YOUR-REPOSITORY.git
cd YOUR-REPOSITORY
go test ./... -count=1
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe list
```

## Build on Linux

```bash
go test ./... -count=1
CGO_ENABLED=0 go build -o vulnora ./cmd/vulnora
./vulnora list
```

## Start the intentionally vulnerable local PHP lab

From the repository root, use a separate terminal:

```bash
php -S 127.0.0.1:8080 -t lab
```

In a second terminal, run the automatic assessment. Windows:

```powershell
.\vulnora.exe scan `
  -u http://127.0.0.1:8080/ -scope path `
  -active -authorize-lab `
  -max-pages 60 -max-requests 160 -max-active-requests 60 `
  -timeout 10s -output demo-results/local.json
```

Vulnora loads installed workflows by default. Providing `-workflow-ids` is optional and restricts execution; do not mistake skipped stateful checks for tested/safe checks. For this lab, R1's canary requires explicit configuration; R3 file-upload verification requires `-r3-control-file`. Dedicated R2, R6 and R7 demonstrations use additional exact lab fixtures.

A scan with `-output` produces raw JSON and offline summary JSON/Markdown/HTML beside it.

## Convenience scripts

The repository includes **Windows Batch files** (`.bat`) and **Linux / WSL shell files** (`.sh`) in its root. Run them **from the repository root**, in the OS for which they were written:

| Purpose | Windows PowerShell | Linux, macOS or WSL |
|---|---|---|
| Compile Vulnora | `.\build.bat` | `bash ./build.sh` |
| Start the loopback PHP lab | `.\start_lab.bat` | `bash ./start_lab.sh` |

`build.bat` creates `vulnora.exe` using `go build -o vulnora.exe ./cmd/vulnora`. `build.sh` compiles `./vulnora` with `CGO_ENABLED=0`. These build scripts **do not** run tests; run `go test ./... -count=1` separately.

`start_lab.bat` and `start_lab.sh` run the bundled intentionally vulnerable PHP site on **127.0.0.1:8080** and keep the terminal occupied. Stop the server using Ctrl+C. The Windows launcher checks PHP on `PATH`, then `C:\php\php.exe`, or accepts an explicit `PHP_EXE` environment variable. Example:

```powershell
$env:PHP_EXE = "C:\php\php.exe"
.\start_lab.bat
```

In another terminal, scan the running lab. Never run both the Python temporary-lab harness and a persistent server on the same directory expecting them to share state: the Python harness uses its own disposable copy.

## Approved R3 and R8 lab checks

The reusable, **loopback-only** R3 approval is already included:

`examples/approvals/r3-local-8080.json`

With the PHP lab running at **http://127.0.0.1:8080/**, use the following commands in a **separate Windows PowerShell terminal**:

```powershell
$env:VULNORA_R8_AUTHZ_APPROVED = "YES"
$env:VULNORA_R8_LIFECYCLE_APPROVED = "YES"

.\vulnora.exe scan `
  -u http://127.0.0.1:8080/ -scope path `
  -r3-control-file .\examples\approvals\r3-local-8080.json `
  -fi-canary r1-fi-canary.txt `
  -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 `
  -active -authorize-lab `
  -max-pages 60 -max-requests 240 -max-active-requests 80 `
  -timeout 10s -output .\demo-results\local-r3-r8.json
```

This is still an **automatic-first** scan; it loads and selects installed `workflows/` definitions without `-workflow-ids`. R3 requires exact approved multipart form matching, and R8 requires its own independently approved fixtures. The R3 file's presence by itself does not run any uploads.

**Before re-running** this scan against the persistent lab, remove only the two known prior upload artifacts as explained in [the R3 approval guide](examples/approvals/README.md), otherwise proof of pre-upload absence may be inconclusive. The `scan_lab.py` disposable harness handles this reset in its temporary copy and creates a dynamically matched approval automatically.

## Python lab verification

The project includes `lab/vulnora-validation/scan_lab.py`, `verify_lab.py` and `compare_reports.py`.

```powershell
py -3 lab\vulnora-validation\scan_lab.py --php "C:\php\php.exe" --vulnora .\vulnora.exe --output-dir .\demo-results\harness
```

The harness targets the temporary owned loopback fixture; see the script's `--help` for other parameters.

## Add vulnerability workflows

Add a valid `.json`, `.yaml` or `.yml` file below `workflows/`. The scanner recursively loads installed definitions and validates operator names and preconditions. Reuse registered operations from `internal/operations/`, or implement and register a new Go operation in the appropriate `register.go`. Add positive, negative, inapplicable and budget-limit tests. A workflow definition cannot bypass the scanner's authorization gates.

## Repository layout

- `cmd/vulnora/` — command-line interface, feature orchestration
- `internal/` — discovery, scanning, assessment, workflows and Go operators
- `workflows/` — declarative vulnerability checks
- `rules/`, `profiles/`, `intelligence/` — rules, assessment profiles, CVE data
- `lab/` — controlled vulnerable/secure PHP fixtures and Python automation
- `examples/`, `fixtures/` — safe examples and fixtures
- `tools/` — supporting Go, Python and browser tooling

## Limitations

The software does not guarantee discovery or exploitation of every vulnerability; evidence scope and skipped reasons are part of the outcome. Native R2 diagnostic artifacts and vulnerable PHP runtime binaries are not included. Never publish private credentials, cookies or target scan results.

The Go module still uses its existing internal import path; changing the GitHub repository name does not require changing the module path for executable builds, but publishing as a Go library requires coordinated import-path migration.

**License:** No license file was present in the source snapshot. The repository owner should explicitly choose and add a license before offering reuse permissions.
