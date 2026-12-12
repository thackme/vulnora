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

## Interactive mode

Run `vulnora` with no arguments in a terminal to open the interactive menu. It walks you through a scan (target, scope, passive or active, limits), asks for authorization before any active test, and lets you open saved reports later. `Esc` goes back one step and `0` exits.

Use `vulnora doctor` (or `vulnora doctor -full`) to check that installed workflows, advisories and optional dependencies are in place.

## Scan from the command line

Passive scan of an authorized target:

```bash
vulnora scan -u https://example.com -scope host -output scan.json
```

Reconnaissance only (map endpoints, forms, technologies, parameters and cookies; no detection, probes or findings):

```bash
vulnora scan -u https://example.com -discovery-only
```

Active assessments need explicit authorization and request budgets:

```bash
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-pages 60 -max-requests 240 -max-active-requests 90 -output scan.json
```

A scan writes its raw JSON plus summary JSON, Markdown and HTML reports. To authenticate, pass `-cookie` (or `-session-cookie-env NAME` to keep it out of shell history). Run `vulnora help advanced` for every command and flag.

Scan limits: `-max-pages` (default 10), `-max-requests` (default 0) and
`-max-active-requests` (default 20, max 90) all accept `0` as unlimited;
unlimited active requests also need `-active -authorize-lab -scope path`. See
[docs/SCAN_LIMITS.md](docs/SCAN_LIMITS.md).

## What it detects

Detection works on **any authorized site**, not just a bundled lab. Findings are classified as observed, potential or confirmed, and a version match alone is never reported as proven exploitability.

| Area | Covers |
|---|---|
| R1 | File inclusion |
| R2 | Known PHP CVEs / version exposure (advisory match, not proof of exploitability) |
| R3 | File upload |
| R4 | Insecure deserialization |
| R5 | Command injection |
| R6 | SQL injection |
| R7 | Path traversal |
| R8 | Session and cookie weaknesses |
| R9 | Configuration exposure (phpinfo, error display) |

See [docs/GENERIC_DETECTION.md](docs/GENERIC_DETECTION.md) for the signals each area reads and how findings are classified under the safety model.

## Adding checks

Vulnora is modular. Detection logic lives in workflow files (`workflows/*.yaml|json`) that compose built-in operators. To add a check, add a file:

```bash
vulnora operators                       # list operators and their safety class
vulnora workflow-validate my-check.yaml # check a new workflow offline
```

See [docs/WRITING_WORKFLOWS.md](docs/WRITING_WORKFLOWS.md), [docs/ADDING_OPERATORS.md](docs/ADDING_OPERATORS.md) and `examples/workflows/`.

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

## Testing

Vulnora does not ship a vulnerable PHP lab. Automated Go tests use narrowly scoped fixtures under `internal/testfixtures/`; run `go test ./... -count=1`. For demonstrations, use your own isolated, authorized environment (for example DVWA); authorization and request-budget controls still apply.

## Release

The release workflow publishes **seven assets**: one MSI, one DEB, one RPM and four signed metadata/signature files. It no longer generates or publishes a lab ZIP. Builds use native Go commands, not root-level build scripts.

## Responsible use

Use Vulnora only on systems you own or are explicitly authorized to assess. See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
