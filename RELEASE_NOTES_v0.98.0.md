# Vulnora v0.98.0 — submission readiness

Adds executive summary, per-source vulnerability coverage, and a remediation review queue to JSON, Markdown and HTML. Coverage is source-specific and does not infer absence or coverage percentages. Confirmed findings lead the queue, potential findings require validation, and source severity sorts each group. Manual and negative evidence do not become remediation findings. Explicit DVWA endpoints identify dedicated assessment categories; duplicate source basenames are rejected to preserve attribution.

HTML prints in A4 landscape with repeating table headers. Open in a browser and select Print / Save as PDF.

No additional network requests or changes to scanning or verification behavior. Use existing completed source reports; do not supply an already aggregated summary. Rebuild the executable after extraction.

Validation: run go test ./... -count=1, go vet ./..., go build -o vulnora.exe ./cmd/vulnora. Compiler checks pending Windows validation.

Example:

```powershell
.\vulnora.exe evidence-report -inputs "fi-vulnerable-v095.json,fi-secure-v095.json,command-vulnerable-v0961.json,command-secure-v0961.json,dvwa-command-low-v0881.json,dvwa-command-high-v0881.json,dvwa-xss-browser-low-v089.json,dvwa-xss-browser-high-v089.json,dvwa-low-v085.json,dvwa-high-v085.json,dvwa-traversal-v094.json,mutillidae-traversal-v094.json" -output evidence-v098.json -markdown evidence-v098.md -html evidence-v098.html
```

Use only source files that exist and that you have reviewed. Older traversal reports without explicit prerequisite diagnostics must not be represented as proof of secure configuration.
