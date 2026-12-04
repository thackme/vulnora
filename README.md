# Vulnora

Go-based PHP vulnerability and exploitability assessment CLI. The scanner automatically discovers YAML/JSON workflows and PHP advisory intelligence and enforces bounded active-scan budgets.

## Install and build

Install the Windows MSI or Linux DEB/RPM from [GitHub Releases](https://github.com/thackme/vulnora/releases). Native scanner installers contain scanner resources, not the intentionally vulnerable PHP lab.

From a source checkout:

```bash
git clone https://github.com/thackme/vulnora.git
cd vulnora
go test ./... -count=1
go build -o vulnora ./cmd/vulnora
```

On Windows, use `go build -o vulnora.exe ./cmd/vulnora`. The module is `github.com/thackme/vulnora`.

## Scan

```bash
vulnora scan -u https://example.com -scope host -output scan.json
```

Only perform active assessments with explicit authorization and appropriate budgets:

```bash
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-pages 60 -max-requests 240 -max-active-requests 90 -output scan.json
```

The scan writes its raw JSON and companion summary JSON, Markdown and HTML reports.

## Testing without a bundled vulnerable lab

The production repository and installers do not include the former standalone PHP training lab. Automated Go tests use narrowly scoped test fixtures under `internal/testfixtures/`. For separate authorized laboratory demonstrations, supply your own isolated environment; scan authorization and request-budget controls remain mandatory.

## Release

The release workflow publishes **seven assets**: one MSI, one DEB, one RPM and four signed metadata/signature files. It no longer generates or publishes a lab ZIP. Builds use native Go commands, not root-level build scripts.

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
