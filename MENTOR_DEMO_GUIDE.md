# Vulnora v1.0.0 engineering RC — reproducible R1–R9 PHP lab demonstration

**Purpose:** demonstrate real functionality to a mentor using the **frozen binary**, not newly compiled development source. Keep assessment claims limited to the effect actually observed. This is a controlled training/lab demo, not unconditional acceptance or proof of all PHP CVEs.

## 0. Lab architecture

- **Demo workstation:** Windows 11 PowerShell, Python 3, XAMPP PHP CLI; current Vulnora repository with `lab/`, `workflows/`, `checks/`, and `intelligence/` assets.
- **Frozen scanner:** `release/v1.0.0-engineering-frozen/Vulnora-v1.0.0-rc.engineering-windows-linux.zip`, SHA-256 `20ec27fb0a776cb53df82579b80f065069f03de5abd7fc1bcbeea226e74d7b0b`. Extract and run `vulnora-windows-amd64.exe`. **Do not substitute** `go run` or a freshly built binary and still call it a frozen binary test.
- **Automated demonstration:** repo `lab/vulnora-validation/verify_lab.py` and `scan_lab.py` start a **disposable, loopback-only** PHP server on `127.0.0.1` with fixture copies. The harness uses explicit `-active -authorize-lab`, finite 160 total / 80 active request budgets, a known file-inclusion marker, and bounded R3 upload controls. It stops and deletes its temporary webroot.
- **Separate realistic applications:** authorized XAMPP DVWA `http://192.168.28.130/dvwa/` and Mutillidae `http://192.168.28.130/mutillidae/` if running. These are optional real-app context, not replacements for controlled positive/negative fixtures. Never expose the deliberately vulnerable disposable lab to a LAN.
- **R2 runtime components:** existing PHP-CGI and PHP-FPM Compose fixtures (or prior verified native R2 evidence), kept separate from the PHP CLI built-in-server demo.

## 1. Pre-demo preparation (Windows PowerShell)

```powershell
cd D:\EST_Test\EST_3\vulnora
Test-Path '.\release\v1.0.0-engineering-frozen\Vulnora-v1.0.0-rc.engineering-windows-linux.zip'
Get-FileHash '.\release\v1.0.0-engineering-frozen\Vulnora-v1.0.0-rc.engineering-windows-linux.zip' -Algorithm SHA256
& 'C:\xampp\php\php.exe' -v
& 'C:\xampp\php\php.exe' -m | Select-String -Pattern 'pdo_sqlite|PDO'
py -3 --version
```

`pdo_sqlite` is needed for the **R6 fixture positive**. If missing, R6 may be `blocked`, not a scanner regression. Check `shell_exec` is enabled for the bounded R5 fixture. PHP server must not be globally exposed. Retain a backup of your frozen ZIP.

Extract **this demo kit** into the project root. Prepare without starting the lab:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Run-FrozenVulnoraMentorDemo.ps1 -PrepareOnly
```

This verifies the frozen checksum, checks required fixtures, unpacks the executable in a timestamped evidence folder, and records the installed definitions.

## 2. Live presentation: independent lab controls + automatic scanner

```powershell
cd D:\EST_Test\EST_3\vulnora
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\Run-FrozenVulnoraMentorDemo.ps1
```

What the script does, sequentially:

1. Verifies frozen archive identity and creates `release/mentor-demo-YYYYMMDD-HHMMSS/`.
2. Runs `verify_lab.py` — independent positive/negative **fixture** checks; records `fixture-controls.json`.
3. Runs `scan_lab.py` with the *extracted frozen executable* and repository definitions — automatic-first controlled scan. The runner creates a new disposable PHP webroot and local server, then stops it.
4. Saves raw scanner JSON and stdout/stderr, fixture-to-finding detection matrix, skipped workflow reasons, an offline report (`p387-report.html`) and a generated `evidence-summary.md`.

**Important:** A zero-exit runner means the scan and report generated, **not** that every R1–R9 vulnerability was verified. Review per-requirement statuses. `matched_positive_cases` counts endpoint matches, not proved exploitability.

## 3. R1–R9 mentor walkthrough / scope of proof

| Requirement | Demonstrate | Evidence and control | Do not claim |
|---|---|---|---|
| **R1 — File inclusion** | Controlled file-read marker against vulnerable fixture | `r1-fi-positive.php`, `r1-fi-secure.php`, canary; scanner findings and verified effect | Reading arbitrary system files |
| **R2 — PHP runtime memory/session, CGI/FPM** | Existing PHP-CGI/FPM fixture outcome plus native UAF evidence as a separate appendix | `lab/r2cgi`, `lab/r2fpm`, saved P389 R2 ASan result, matched affected/fixed controls | Default production RCE or universal CGI exposure |
| **R3 — File upload** | Bounded accepted/rejected multipart upload, inert retrieval; separately scrutinize available fixed PHP execution control | `upload-vulnerable`, `upload-secure`, `p387-r3-approval.json`, scanner `parameter_assessments` | Arbitrary upload-to-RCE without actual execution evidence |
| **R4 — Deserialization** | Harmless `__wakeup` marker against vulnerable vs `allowed_classes` secure fixture | `deser-vulnerable.php`, `deser-secure.php`; source-described bounded effect | Gadget-chain RCE |
| **R5 — Command injection** | Fixed harmless command-marker differential vs secure literal handling | `command-vulnerable.php`, `command-secure.php`; approved local control | Unrestricted commands or persistence |
| **R6 — SQL injection** | Boolean response differential in SQLite fixture vs prepared statement | `sql-vulnerable.php`, `sql-secure.php`; `pdo_sqlite` required | Database dumping or external DB compromise |
| **R7 — Path traversal** | Read only approved marker outside fixture's permitted subdirectory vs denied control | `traversal-vulnerable.php`, `traversal-secure.php`; scanner-specific traversal rule | Unbounded filesystem read |
| **R8 — Authentication/session** | Login and protected-access transitions; session continuity / negative unauthenticated access | `auth-session`, `r8-session-fixture.php`; `VULNORA_R8_LIFECYCLE_APPROVED=YES` in disposable harness | Authentication bypass, hijacking or account compromise |
| **R9 — PHP configuration exposure** | `phpinfo.php`/diagnostic page vs non-disclosing control | Observed values, SAPI/version, info disclosure and severity boundary | CVE exploitability proven solely by version disclosure |

For each row, show: **positive lab behavior → negative control → scanner workflow outcome → finding and evidence → limitation/remediation**. If the runner marks a prerequisite `blocked` or a workflow `not_assessed`, explain that honestly.

## 4. Real DVWA demo (passive, no login credentials required)

Using the extracted frozen executable path printed in `demo-provenance.json`, run (replace `$exe` with that path):

```powershell
$exe = '<path-from-demo-provenance-to-vulnora-windows-amd64.exe>'
& $exe scan -u 'http://192.168.28.130/dvwa/' -scope path -max-pages 5 -max-requests 40 -timeout 15s -auto-probes=false -output '.\release\mentor-dvwa-passive.json'
```

This demonstrates real Apache/PHP detection, redirect/login-page recognition, workflow inventory and conservative CVE version applicability. **It does not prove authenticated R1–R9**, and a login-page result may have only a technology disclosure finding.

For authenticated DVWA comparison, log in through your own browser and use a fresh authorized session via `VULNORA_SESSION_COOKIE`. Never record that value in presentation files, terminal transcripts or JSON exports. The frozen CLI accepts `-session-cookie-env VULNORA_SESSION_COOKIE`; use the same target and passive flags. Confirm that authenticated coverage changes. The tool's authorization checks may require `-authorize-lab` for controlled active tests; do not enable active tests on shared hosts.

## 5. Separate R2 CGI/FPM runtime demonstration (optional if already evidenced)

**Prerequisites:** Docker Compose, real local CGI/FPM runtime fixtures. Never expose services beyond loopback. This validates SAPI/compatibility, **not** CVE exploitation.

```powershell
# Only when fixture ports have been checked as loopback-bound:
docker compose -f .\lab\r2cgi\compose.yaml up -d --build
docker compose -f .\lab\r2fpm\compose.yaml up -d

go run ./tools/r2cgi -fixture lab/r2cgi -output .\release\mentor-r2-cgi.json
go run ./tools/r2fpm -fixture lab/r2fpm -output .\release\mentor-r2-fpm.json
go run ./tools/r2dual -root . -output .\release\mentor-r2-dual.json

docker compose -f .\lab\r2cgi\compose.yaml down
docker compose -f .\lab\r2fpm\compose.yaml down
```

These commands use **separate Go evidence tools in the repository**, not the frozen scanner executable. Clearly label that distinction in the demo. For runtime-specific ASan diagnostic evidence, show the **existing** P389 R2 saved report rather than trying to reproduce memory corruption during a live presentation. A PHP 8.2 XAMPP deployment is not equivalent to affected 8.3/8.5 FPM runtime builds.

## 6. Presenting evidence / rerunning later

- Save the full timestamped `release/mentor-demo-*` folder; it includes lab controls, scanner JSON, per-area matrix and offline report.
- Capture a terminal screenshot of the SHA-256 verification, successful fixture checks and scanner output, plus the HTML findings summary.
- Open `p387-report.html`, then `evidence-summary.md`, then any detail JSON needed for a specific R1–R9 requirement.
- For a rerun, execute the **same script with the same frozen ZIP and unchanged repo lab/workflow definitions**. The PHP server uses a fresh random loopback port, so exact URLs/hashes of generated evidence can differ. Compare classifications/effects, not byte-for-byte output.
- Record `git rev-parse HEAD` and `git status --short` if available, because the frozen ZIP does not embed a snapshot of the external YAML and lab fixture definitions.
- Clear the demo's disposable server automatically through the harness; stop Docker Compose services if R2 run; never publish the lab or leave an active vulnerable server running.
- **Formal mentor signoff is deferred; 0/31 approvals.** Do not relabel all R1–R9 as confirmed vulnerabilities simply because the scan exits successfully.

## 7. Suggested live explanation to the mentor

“Vulnora is a Go-based security assessment CLI. The scanner loads installed YAML/JSON workflow definitions, discovers the target and executes applicable bounded operations. It separates positive results from observations, negative tests and skipped workflows. For reproducibility, I use a frozen executable verified by SHA-256 and a disposable PHP lab with both intentionally vulnerable and secured controls. Each R1–R9 area has a test objective; I show the actual scanner evidence and explicitly distinguish bounded effects from broader exploitation. Finally, the tool generates an evidence-backed offline report. Windows/Linux engineering regression passed, while some runtime-specific R2 conditions remain subject to deployment prerequisites.”
