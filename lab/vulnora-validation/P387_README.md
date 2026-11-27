# P387 — Scanner vs. controlled PHP lab

Run after the existing `verify_lab.py` controls are green. This tool creates a **disposable loopback-only** PHP document root, adds a local crawl index, runs Vulnora in automatic-first mode (no `-workflow-ids`), generates a real scan JSON + offline report, and saves a finding/observation-to-fixture matrix. It then stops the PHP server.

From the Vulnora repo on Windows:

```powershell
py -3 .\lab\vulnora-validation\scan_lab.py `
  --php C:\php\php.exe `
  --vulnora .\vulnora.exe `
  --output-dir .\p387-results
```

Run `go build -o vulnora.exe ./cmd/vulnora` first if needed.

**Outputs**: `p387-scan.json`, `p387-detection-matrix.json`, `p387-scan-stdout.txt`, `p387-scan-stderr.txt`, `p387-report.json`, `p387-report.md`, `p387-report.html`.

**Interpretation**: This integration deliberately does not claim all vulnerabilities are detected. `matched_positive_cases` means only that a finding or observation references the matching fixture URL. A finding must also have appropriate evidence and status to count as verified exploitation; the matrix preserves those fields for review. The secure negatives are also included to identify false-positive findings, not to increase positive detection counts. A fixture omitted from the scanner's findings may be out of workflow eligibility or outside the configured bounded prerequisites. `verify_lab.py` verifies fixture behavior independently.

The runner supplies the owned file-inclusion canary and its marker to meet the existing explicit authorization gate. Other prerequisites such as bounded POST upload/deserialization controls, authenticated context, CGI/FPM runtime, and genuine upload execution are **not silently bypassed**. R2, R3 script execution, and R8 bypass remain separate acceptance items.

The harness sets `-max-requests 160` (configurable up to 300) and `-max-active-requests 80` for this expressly authorized loopback-only lab. It does not expose the test app on an external interface or retain sensitive session cookies. A nonzero Vulnora/report command exits with an error, preserving logs.

See `P387_REPAIR_NOTES.md` for the November 26 consolidated R3/R7/R8 fix, current verified results, and Windows recheck.
