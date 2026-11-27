# v0.87 Windows acceptance test

1. Extract the ZIP to a fresh directory (or back up your existing project files first).
2. Copy the previously generated JSON reports into your working directory.
3. Run `evidence-report` with comma-separated report paths. No credentials or session cookies are needed.
4. Check `summary`, `confirmed_findings`, `potential_findings`, `negative_controls`, and `manual_evidence` separately. Do not interpret `not_demonstrated` as secure.
5. Check that the one confirmed SQL injection result is attributed to DVWA Low, not High, and that fixture findings remain associated with localhost.

Example minimum test:

```powershell
.\vulnora.exe evidence-report -inputs ".\dvwa-low-v085.json,.\dvwa-high-v085.json" -output .\unified-sql-v087.json -markdown .\unified-sql-v087.md
Get-Content .\unified-sql-v087.json
```

Expected: one confirmed SQL injection finding, one negative-control entry, zero automated XSS findings. Run more inputs to expand the summary.
