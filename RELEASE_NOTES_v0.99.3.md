# Vulnora v0.99.3 — Controlled traversal evidence

Preserves successful generic-path-traversal parameter assessments as observations in consolidated reports, distinctly from file inclusion and confirmed vulnerabilities. CWE-22 remains indicative. Legacy observed records without a reason are inconclusive. Includes regression checks and the v0.99.2 advisory test hotfix.

The two synthetic PHP fixtures exercise the existing workflow without opening any user-selected file: the positive fixture serves a fixed marker for an explicit parent alias, and the secure fixture rejects parent aliases while serving the direct marker. This verifies the scanner's classification and reporting pipeline, not actual arbitrary file access or a real filesystem boundary escape.

## Windows validation

Run `go test ./... -count=1`, `go vet ./...`, `go build -o vulnora.exe ./cmd/vulnora`.

Start `php -S 127.0.0.1:8080 -t lab` in a separate terminal. Use only the local synthetic fixtures.

```powershell
.\vulnora.exe scan -u "http://127.0.0.1:8080/traversal-positive.php?file=readme.txt" -scope path -max-pages 1 -max-requests 12 -active -auto-probes=false -workflows workflows -workflow-ids generic-path-traversal -fi-canary canary.txt -fi-marker VULNORA_TRAVERSAL_LAB_0993 -output traversal-positive-v0993.json
.\vulnora.exe scan -u "http://127.0.0.1:8080/traversal-secure.php?file=readme.txt" -scope path -max-pages 1 -max-requests 12 -active -auto-probes=false -workflows workflows -workflow-ids generic-path-traversal -fi-canary canary.txt -fi-marker VULNORA_TRAVERSAL_LAB_0993 -output traversal-secure-v0993.json
.\vulnora.exe evidence-report -inputs "traversal-positive-v0993.json,traversal-secure-v0993.json" -output evidence-traversal-v0993.json -markdown evidence-traversal-v0993.md -html evidence-traversal-v0993.html
```

Expected parameter outcomes: `observed` and `not_observed`, respectively. The aggregate includes one traversal observation and one explicit negative, not confirmed traversal exploitation. Other passive findings may appear independently. Go/PHP execution remains pending in the packaging environment.
