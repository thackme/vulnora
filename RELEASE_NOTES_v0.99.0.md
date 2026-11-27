# Vulnora v0.99.0 — Release candidate

Reporting-only stabilization. No changes to scanning, workflow execution, vulnerability classifications or network authorization.

- Portrait A4 printing, tighter spacing, fixed source-table columns and repeated headers.
- Human-readable summary tile labels and consistent ordering.
- Generator version and UTC generation timestamp in JSON, Markdown and HTML. Existing schema version and evidence classifications remain unchanged.
- Regression test for metadata and print rules.

## Windows validation

Extract the source package to a separate directory, or overlay the updated source files onto v0.98.0. Keep your existing source assessment reports. Rebuild before executing:

```powershell
go test ./... -count=1
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs "fi-vulnerable-v095.json,fi-secure-v095.json,command-vulnerable-v0961.json,command-secure-v0961.json,dvwa-command-low-v0881.json,dvwa-command-high-v0881.json,dvwa-xss-browser-low-v089.json,dvwa-xss-browser-high-v089.json,dvwa-low-v085.json,dvwa-high-v085.json,dvwa-traversal-v094.json,mutillidae-traversal-v094.json" -output evidence-v099.json -markdown evidence-v099.md -html evidence-v099.html
Start-Process .\evidence-v099.html
```

For PDF use the browser's built-in **Save as PDF** destination (not Microsoft Print to PDF), A4, portrait, scale 100% and headers/footers disabled. The HTML remains text-based; PDF text searchability depends on the selected export engine. Verify orientation and select/copy text from the resulting PDF. PDF generation itself is not a Vulnora command.

For the same twelve input reports, expect 5 confirmed, 2 potential, 2 observations, 6 negative controls and 0 manual entries. A negative control is not proof of security. Path traversal without sufficient prerequisite diagnostics remains inconclusive.

This is source delivery; Windows compilation and regression tests must be verified on the target machine. No LLM authoring or new scanning functions are added.
