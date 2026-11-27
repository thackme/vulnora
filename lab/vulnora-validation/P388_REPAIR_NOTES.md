# P388 first consolidated functional repairs — 26 November 2026

## Actual changes

- R3: disposable vulnerable PHP fixture accepts exactly one fixed harmless PHP echo script on loopback; the secure endpoint rejects it. The independent lab verifier checks pre-upload 404, secure denial, bounded vulnerable acceptance, and the executed output marker. This is a **fixture proof only**: the Vulnora scanner currently emits an inert retrieval observation, **not** a scanner-confirmed executable-upload result.
- R7: restore an ordinary HTTP 200 baseline on the vulnerable traversal endpoint; the existing Go `generic-path-traversal` operator can now demonstrate its bounded parent-directory canary. The scanner detection matrix requires this specific workflow for R7, preventing a file-inclusion finding at the traversal URL from being miscounted.
- Request budgets, automatic workflow selection, authorization gates, the R8 isolated lifecycle proof, advisory applicability semantics, and original release requirements were not weakened.

## Local test results

- Dedicated PHP control verifier: **20 passed / 0 failed / 3 blocked**. Blocked: real-runtime R2 CVE, R8 bypass/hijack proof, and R6 SQLite because the local Linux PHP lacks `pdo_sqlite`.
- Scanner: completed, **8/9** positives, **0/7** negatives. R7 is now an independent traversal workflow observation. The only unmatched positive is R6 without SQLite locally; prior Windows run has SQLite support.
- Focused Go packages tested: internal/operations/verification, internal/scanner, internal/workflow.

## Remaining P388 acceptance

- R3 scanner-side automatic bounded executable-upload validation is **not** complete; never upgrade an inert-retrieval finding into executable upload evidence.
- R2 requires real affected CGI/FPM environments, R4 gadget-chain breadth remains scope-dependent, R8 privilege/session violations need independent evidence.
- M2, M3, M5, P08, P13, P14 need final adjudication against the original 31-item baseline; they are **not** automatically approved by this patch.

## Windows follow-up (once, after patch)

```powershell
go build -o vulnora.exe ./cmd/vulnora
py -3 .\lab\vulnora-validation\verify_lab.py --php "C:\php\php.exe" --output .\p388-controls.json
py -3 .\lab\vulnora-validation\scan_lab.py --php "C:\php\php.exe" --vulnora .\vulnora.exe --output-dir .\p388-results
```

Check that R7 `generic-path-traversal` appears as an observation and that no R1 result alone is counted as R7. Do not claim P388/31-31 acceptance solely from the URL match counts.
