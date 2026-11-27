# Vulnora v0.87: Offline Unified Evidence Report

v0.87 adds **`evidence-report`**, an offline JSON summary command which combines existing assessment reports without scanning, network traffic, or exploitation. The v0.86 scanner and verified check commands remain unchanged.

## Commands

```powershell
.\vulnora.exe evidence-report -inputs ".\dvwa-low-v085.json,.\dvwa-high-v085.json,.\dvwa-xss-low-v086.json,.\dvwa-xss-high-v086.json,.\dvwa-fi-low-v086.json,.\dvwa-fi-high-v086.json,.\command-vulnerable-v086.json,.\command-secure-v086.json,.\loose-vulnerable-v086.json,.\loose-secure-v086.json,.\deser-vulnerable-v086.json,.\deser-secure-v086.json" -output .\unified-evidence-v087.json -markdown .\unified-evidence-v087.md
Get-Content .\unified-evidence-v087.json
```

Input filenames are **examples** based on the lab runs. Ensure they exist in the working directory. You may use any subset. Results are categorized by original source status, not re-assessed. Scanner reports that include unrelated PHP disclosure rules are retained as `potential_findings`; nothing is silently removed.

Optional operator-attested browser test: create `manual-xss-low.json` with the following structure, replacing the evidence reference with your own screenshot path (no cookies or credentials):

```json
{
  "category": "Reflected XSS",
  "endpoint": "http://192.168.189.128/dvwa/vulnerabilities/xss_r/",
  "security_level": "low",
  "browser_marker": "XSS_EXECUTED_2026",
  "observed_value": "XSS_EXECUTED_2026",
  "evidence_reference": "xss-low-browser-screenshot.png",
  "operator_verified": true
}
```

Then append `-manual-xss .\manual-xss-low.json`. This is **manually attested evidence**. It is stored under `manual_evidence`, **never** in `confirmed_findings`. No browser is launched by the aggregator. Only the screenshot basename is referenced; the file's existence and screenshot authenticity are not verified by this tool.

## Scope and limitations

- Offline aggregation only; no additional authentication, scanning, test execution, or vulnerability confirmation.
- Every source stays attributed to its original target and file. Different applications, versions, security levels, and fixture-specific findings are not treated as a single target.
- Existing reported severity is preserved, never invented. `potential`, `observed`, `confirmed`, and `not_demonstrated` are not collapsed into the same status.
- The command supports both a normalized JSON evidence report and a readable Markdown table. This is an **evidence summary**, not a signed professional pentest report; a formal report requires explicit scope, severity rationale, threat model and manual review.
- No automated XSS execution proof and no DVWA POST command injection capability were added.
