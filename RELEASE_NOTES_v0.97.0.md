# Vulnora v0.97.0 — final assessment reporting

Adds an evidence matrix to existing offline JSON and Markdown summaries, and optional standalone HTML export using `-html report.html`. Preserves previous finding counts and verification status. Mappings are indicative, version-pinned to OWASP Top 10:2025 (https://top10.owasp.org/2025/) and CWE (https://cwe.mitre.org/). Unknown mappings remain unmapped. Configuration disclosures use an OWASP category without asserting a specific CWE; source severity is preserved without assigning CVSS or statistical confidence. No new network activity, verification behavior, or payloads.

HTML uses escaped text and no external resources or scripts. Source references, bounded exploitability, controls, remediation and limitations are presented separately.

Windows source preview: run go test ./... -count=1, go vet ./..., and go build -o vulnora.exe ./cmd/vulnora. The complete archive includes an older executable, which must be rebuilt. Compiler checks pending Windows verification.
