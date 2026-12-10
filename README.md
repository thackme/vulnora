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

Scan limits: `-max-pages` (default 10), `-max-requests` (default 0) and
`-max-active-requests` (default 20, max 90) all accept `0` as unlimited;
unlimited active requests also need `-active -authorize-lab -scope path`. See
[docs/SCAN_LIMITS.md](docs/SCAN_LIMITS.md).

Detection works on **any authorized site**, not just the bundled lab. See
[docs/GENERIC_DETECTION.md](docs/GENERIC_DETECTION.md) for the R1–R9 coverage
matrix, the signals each area reads, and how findings are classified
(observed / potential / confirmed) under the safety model.

## Adding checks

Vulnora is modular. Detection logic lives in workflow files (`workflows/*.yaml|json`) that compose built-in operators. To add a check, add a file:

```bash
vulnora operators                       # list operators and their safety class
vulnora workflow-validate my-check.yaml # check a new workflow offline
```

See [docs/WRITING_WORKFLOWS.md](docs/WRITING_WORKFLOWS.md), [docs/ADDING_OPERATORS.md](docs/ADDING_OPERATORS.md) and `examples/workflows/`.

## Reviewing Composer dependency inventory

For an authorized deployment, review a locally supplied Composer lockfile:

```bash
vulnora composer-review -lock composer.lock -output composer-review.json
```

This offline command currently evaluates PHPUnit against CVE-2017-9841 and
distinguishes production and development dependency declarations. The
published CVSS is advisory metadata, not a target-specific score. Lockfile
entries do not establish installation, web exposure or exploitability. An
empty result means no matching PHPUnit entry was identified in the supplied
inventory, not that the deployment is secure.

## Keeping PHP advisory intelligence current

`vulnora advisory-update` pulls PHP CVEs modified in the last 90 days from the NVD API (`cpe:2.3:a:php:php`), including each CVE's affected PHP version ranges. Scans then match the detected PHP version against those ranges as well as the curated advisories. A match is reported as *potential*: vendor backports and runtime prerequisites remain unverified. The command contacts NVD only, never a scan target, and it caches results for 24 hours unless `-force` is given.

To refresh automatically, either add `-refresh-advisories` to `vulnora scan`, which refreshes first if the catalog is over 24 hours old and only warns on failure, or schedule the command:

```bash
# Linux/WSL: daily at 06:00 (crontab -e)
0 6 * * * /usr/bin/vulnora advisory-update >> "$HOME/.vulnora-advisory.log" 2>&1
```

```powershell
# Windows: daily at 06:00
schtasks /Create /SC DAILY /ST 06:00 /TN "Vulnora advisory update" /TR "vulnora.exe advisory-update"
```

## Testing without a bundled vulnerable lab

The production repository and installers do not include the former standalone PHP training lab. Automated Go tests use narrowly scoped test fixtures under `internal/testfixtures/`. For separate authorized laboratory demonstrations, supply your own isolated environment; scan authorization and request-budget controls remain mandatory.

## Release

The release workflow publishes **seven assets**: one MSI, one DEB, one RPM and four signed metadata/signature files. It no longer generates or publishes a lab ZIP. Builds use native Go commands, not root-level build scripts.

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
