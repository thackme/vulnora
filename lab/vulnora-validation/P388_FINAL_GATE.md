# P388 — Focused final evidence gate (not mentor approval)

The Windows operator already reported:
- R3 scanner fixed PHP upload execution observed; 9/9 positive and 0/7 negative lab fixture matches.
- PHP-CGI 8.2.36 `cgi-fcgi`: 10/10 scoped checks passed.
- PHP-FPM: 12/12 scoped checks passed.
- Dual-track: 10/10 bounded checks passed, **decision `review_required`**, with three distinct FPM workers.

These are user-provided results; the JSON artifacts have not been independently imported into this project snapshot. Do not equate scoped CGI/FPM tests with affected-CVE exploitation or native memory-safety proof. The `r2dual` report explicitly retains these limitations. R8's current fixture verifies session lifecycle/legitimate access; it does not verify bypass/hijack.

## P14 — compare EXACTLY the same saved input, with native executables

Using PowerShell from the extracted project on Windows:

```powershell
$scan = 'p388-r3-results\p387-scan.json'
if (!(Test-Path $scan)) { throw "Missing Windows scan evidence: $scan" }
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs $scan -output p388-win-report.json
```

In WSL Linux from the **same project folder** (your Windows D: drive is usually mounted at `/mnt/d`):

```bash
cd /mnt/d/EST_Test/EST_3/vulnora
# Confirm Go is installed natively in WSL: go version
go build -o vulnora-linux ./cmd/vulnora
./vulnora-linux evidence-report -inputs p388-r3-results/p387-scan.json -output p388-linux-report.json
python3 lab/vulnora-validation/compare_reports.py p388-win-report.json p388-linux-report.json
```

Expected `PASS` means identical assessment semantics on identical input, **not** Linux native scanner equivalence. Investigate any `MISMATCH` before claiming P14 acceptance. Only transient `127.0.0.1` ports are normalized; CVSS, risk, exploitability, findings, observations, advisory decisions and workflow outcomes are compared. Nonlocal URLs are never normalized.

## Remaining release decisions

- R2: CGI/FPM scoped behavior verified; real affected interpreter/CVE and native memory behavior remain unproven, dual-track review required.
- R3: scanner-side bounded PHP execution verified; no unrestricted execution claim.
- R4: controlled object effect only; arbitrary gadget-chain impact unverified.
- M2: distinguish version-based applicability, patched vendor backports, and unassessed discovered CVEs; no blanket current/affected assertion.
- M3: 9/9 positive URL-match checks and 0/7 negatives; distinguish URL match from full R1–R9 exploitability.
- M5/P08: preserve observation vs confirmed-finding and risk review; never auto-promote without evidence.
- P13: CGI/FPM supported fixture compatibility established in operator logs; wider deployment and vulnerable-CVE reproduction not established.
- P14: offline identical-source native comparison pending operator execution; native live scanner parity not measured here.

P388 has **not** approved the original 31/31 baseline. P389 acceptance review and P390 mentor signoff follow once original conditions are adjudicated.
