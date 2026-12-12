<div align="center">

<p><img src="docs/assets/banner.svg" alt="Vulnora: PHP vulnerability and exploitability assessment" width="100%"></p>

<p></p>

<a href="https://github.com/thackme/vulnora/releases"><img alt="Release" src="https://img.shields.io/github/v/release/thackme/vulnora?include_prereleases&label=release&style=flat-square&labelColor=0B1220&color=16C8FC"></a>
<a href="go.mod"><img alt="Go 1.23+" src="https://img.shields.io/badge/go-1.23+-16C8FC?style=flat-square&labelColor=0B1220"></a>
<a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-apache%202.0-16C8FC?style=flat-square&labelColor=0B1220"></a>

<p></p>

<a href="#-quick-start"><img alt="Quick start" src="https://img.shields.io/badge/Quick%20start-0B1220?style=for-the-badge"></a>
<a href="#-what-vulnora-looks-for"><img alt="What it finds" src="https://img.shields.io/badge/What%20it%20finds-0B1220?style=for-the-badge"></a>
<a href="#-three-ways-to-scan"><img alt="Scan modes" src="https://img.shields.io/badge/Scan%20modes-0B1220?style=for-the-badge"></a>
<a href="#-teach-it-a-new-check"><img alt="Workflows" src="https://img.shields.io/badge/Workflows-0B1220?style=for-the-badge"></a>
<a href="#-install-and-build"><img alt="Install" src="https://img.shields.io/badge/Install-0B1220?style=for-the-badge"></a>

</div>

---

Most scanners tell you a PHP site *might* be vulnerable. **Vulnora tells you how sure it is.**
It is a single Go binary that crawls a site you are authorized to test, reads the evidence
the application already gives away and, only when you allow it, runs small, bounded checks
to confirm what it saw.

<table>
<tr>
<td width="33%" valign="top">

### 🎯 Honest findings
Three clear labels, evidence for each, and no version-only "exploit" claims.

</td>
<td width="33%" valign="top">

### 🧩 Modular by design
Go operators are the building blocks. A new check is a YAML file, not a code change.

</td>
<td width="33%" valign="top">

### 🛡️ Safe by default
Scope enforced, active checks opt-in and budgeted, evidence redacted.

</td>
</tr>
<tr>
<td valign="top">

### 🔍 Nine risk areas
File inclusion to configuration exposure, on any authorized PHP site.

</td>
<td valign="top">

### 📊 Ready-to-share reports
JSON, Markdown and HTML from every scan.

</td>
<td valign="top">

### 🔄 Fresh CVE data
PHP advisories from NVD with affected version ranges.

</td>
</tr>
</table>

## 👥 Who it is for

- **Security students and trainers** working through intentionally vulnerable
  PHP labs such as DVWA and Mutillidae.
- **Developers and testers** who want a quick, honest read on a PHP site they
  own before it ships.

> [!IMPORTANT]
> Use Vulnora only on systems you own or are explicitly authorized to assess.
> See [Safety first](#%EF%B8%8F-safety-first).

## 🚀 Quick start

1. Install the MSI (Windows), DEB or RPM (Linux) from
   [GitHub Releases](https://github.com/thackme/vulnora/releases).
   The exact commands are under [Install and build](#-install-and-build).
2. Check the installation:

   ```bash
   vulnora doctor
   ```

3. Run a passive scan of a site you are authorized to test:

   ```bash
   vulnora scan -u https://your-site.example -scope host -output scan.json
   ```

That one scan writes four files: the raw `scan.json` plus
`scan-summary.json`, `scan-summary.md` and `scan-summary.html`.

> [!TIP]
> Prefer menus to flags? Just run `vulnora` with no arguments.

## 🖥️ The interactive menu

Run `vulnora` in a terminal and it opens with an animated wordmark and a
main menu:

| # | Option | What it does |
|---|---|---|
| 1 | ⚡ **Full Automatic Scan** | Authorized active assessment across every area. |
| 2 | 🎯 **Vulnerability-Based Scan** | Pick the areas you care about; only those workflows run. |
| 3 | 👁️ **Passive Scan** | Reconnaissance only. Maps the site and reports nothing as a finding. |
| 4 | 📄 **Reports** | Browse and reopen saved scan reports. |
| 5 | 📚 **Workflow Library** | Browse the vulnerability catalog, inspect plans, read how workflows are chosen. |
| 6 | 🩺 **Doctor / Update** | Check the installation, check for updates, refresh the CVE database. |

A scan walks you through the target, authentication (none, cookie or
username and password), a scan profile (default, custom, saved or
unlimited) and where to save the report. <kbd>Esc</kbd> goes back one step and <kbd>0</kbd> exits.

## 🔭 Three ways to scan

#### 👁️ Passive (default)

Vulnora crawls within scope, reads responses and
reports what they already reveal: error messages, disclosed versions, cookie
flags, upload forms and so on. The [Quick start](#-quick-start) scan is a passive scan.

#### 🗺️ Recon only

Maps the attack surface (endpoints, forms, technologies,
parameters, cookies and notable paths) and stops there: no detection, no
probes, no findings.

```bash
vulnora scan -u https://your-site.example -discovery-only
```

#### ⚡ Active (authorized labs)

Adds bounded confirmation checks. It needs both `-active` and
`-authorize-lab`, and every active request counts against a budget.

```bash
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab \
  -max-pages 60 -max-requests 240 -max-active-requests 90 -output scan.json
```

To scan behind a login, pass `-cookie`, or use `-session-cookie-env NAME` to
keep the cookie out of your shell history.

<details>
<summary><b>📏 Scan limits</b> (defaults, ranges and the unlimited option)</summary>

Command-line defaults for `vulnora scan`:

| Flag | Default | Allowed values | `0` means |
|---|---|---|---|
| `-max-pages` | 10 | 0 or more | crawl every in-scope page |
| `-max-requests` | 0 (unlimited) | 0 or more | no total request ceiling |
| `-max-active-requests` | 20 | 0, or 1 to 90 | no active limit |

- 1 to 20 active requests work on any scan.
- 21 to 90 also need `-active -authorize-lab -scope path` and a finite
  `-max-requests` at least as large.
- `0` (unlimited active) needs `-active -authorize-lab -scope path`.

The interactive menu uses its own **Default** profile: 60 pages, 240
requests and 90 active requests (80 active when you log in with a cookie or
credentials). Its **Unlimited** profile removes the limits (active scans keep a
1,073,741,824-request ceiling so lab proofs can reserve budget) and active
scans ask you to type `UNLIMITED` first.

Details and edge cases are in [docs/SCAN_LIMITS.md](docs/SCAN_LIMITS.md).

</details>

## 🔍 What Vulnora looks for

Detection works on **any authorized site**, not only a bundled lab. The nine
assessment areas:

| Area | Weakness | Typical signal | Usual result |
|---|---|---|---|
| **R1** | File inclusion | `failed to open stream` near include/require, stream wrappers | potential |
| **R2** | Known PHP CVEs | Disclosed PHP version inside a curated or NVD affected range | potential / observed |
| **R3** | File upload | Upload forms, with or without client-side filters | observed |
| **R4** | Insecure deserialization | Serialized PHP data in cookies or bodies, `unserialize()` errors | potential (high in a cookie) |
| **R5** | Command injection | Shell error output, `uid=`/`gid=` output | potential, confirmed on `id` output |
| **R6** | SQL injection | SQL error signatures and response differentials | potential |
| **R7** | Path traversal | File-function errors, leaked `passwd`/ini contents | potential, confirmed on a leaked system file |
| **R8** | Session and cookies | Session cookies missing HttpOnly, Secure or SameSite | confirmed |
| **R9** | Configuration exposure | phpinfo pages, displayed PHP errors, disclosed PHP version (header and composer-file checks ship as examples in `examples/workflows/`) | potential / observed |

What each label means:

| Label | Meaning |
|---|---|
| 🔵 **observed** | The attack surface exists (for example, an upload form). |
| 🟡 **potential** | Something consistent with the weakness was seen, but exploitation is not proven. |
| 🔴 **confirmed** | The response itself proves the effect, found by a bounded, non-destructive check. |

The full signal list is in [docs/GENERIC_DETECTION.md](docs/GENERIC_DETECTION.md).

## 📊 Reports

Each scan keeps its raw evidence in JSON and builds a summary next to it in
JSON, Markdown and HTML. Sensitive evidence is redacted: findings describe
the signature that matched instead of copying request input or response
bodies.

To merge several scans into one report without touching the network:

```bash
vulnora evidence-report -inputs scan1.json,scan2.json -output summary.json -markdown summary.md
```

## 🛡️ Safety first

Vulnora is careful by design, not by convention:

- **Scope is enforced.** Requests stay inside the `-scope` you set (`host` or
  `path`); out-of-scope URLs are never contacted.
- **Active means opt-in.** Nothing that carries test input is sent without
  `-active -authorize-lab`, and the interactive menu asks you to confirm
  authorization first.
- **Budgets are real.** Active requests are capped, and each active check
  stops after its own small, fixed number of requests even when the overall
  budget is unlimited. See [Scan limits](#-three-ways-to-scan).
- **No weaponized payloads.** Checks read evidence and use harmless markers;
  they do not destroy or extract data.

## 🧩 Teach it a new check

Built-in Go **operators** are the building blocks, and YAML or JSON
**workflow** files compose them into checks:

```text
operators (Go, built in)  ──►  workflow file (YAML, yours)  ──►  finding in the report
```


```yaml
id: php-display-errors-on
kind: vulnerability
name: PHP errors displayed to visitors
severity: low
area: R9 Configuration exposure
steps:
  - use: http.get
    path: ./
    save_as: page
  - use: response.body_regex
    input: page
    value: '(?i)<b>(warning|fatal error)</b>:.{1,300} on line <b>[0-9]+</b>'
    save_as: php_error
result:
  confirmed_when: php_error
  status: potential
```

```bash
vulnora operators                       # list operators and their safety class
vulnora workflow-validate my-check.yaml # check a workflow offline
```

Start with [docs/WRITING_WORKFLOWS.md](docs/WRITING_WORKFLOWS.md) and the
samples in [examples/workflows/](examples/workflows/). To add a new operator,
see [docs/ADDING_OPERATORS.md](docs/ADDING_OPERATORS.md).

## 🔄 Keep the CVE data fresh

`vulnora advisory-update` pulls PHP CVEs modified in the last 90 days from
the NVD API, including each CVE's affected version ranges. It talks to NVD
only, never to a scan target, and caches results for 24 hours unless you
pass `-force`.

Refresh automatically with `vulnora scan -refresh-advisories` (refreshes
first if the catalog is over a day old), or schedule it:

<details>
<summary><b>⏰ Scheduled refresh</b> (Linux cron and Windows Task Scheduler)</summary>


```bash
# Linux: daily at 06:00 (crontab -e)
0 6 * * * /usr/bin/vulnora advisory-update >> "$HOME/.vulnora-advisory.log" 2>&1
```

```powershell
# Windows: daily at 06:00
schtasks /Create /SC DAILY /ST 06:00 /TN "Vulnora advisory update" /TR "vulnora.exe advisory-update"
```

</details>

To check one PHP version offline: `vulnora advisory-check -php-version 8.2.12`.

## 📦 Install and build

**Installers.** Download the package for your system from
[GitHub Releases](https://github.com/thackme/vulnora/releases). Packages
contain the scanner and its resources, not a vulnerable lab. Replace the
version numbers below with the ones in the release you downloaded.

#### 🪟 Windows (MSI)

```powershell
msiexec /i Vulnora-Setup-0.100.43-x64.msi
```

#### 🐧 Debian / Ubuntu (DEB)

```bash
sudo apt install ./vulnora_0.100.43-1_amd64.deb
```

#### 🎩 Fedora / RHEL (RPM)

```bash
sudo dnf install ./vulnora-0.100.43-1.x86_64.rpm
```

#### 🛠️ From source

```bash
git clone https://github.com/thackme/vulnora.git
cd vulnora
go build -o vulnora ./cmd/vulnora        # on Windows: -o vulnora.exe
```

For a deeper installation check run `vulnora doctor -full`. Every command
and flag is listed by `vulnora help advanced`.

**Updates.** `vulnora check-update` and `vulnora update` install signed,
verified releases on managed installations.

The optional browser-based XSS check on DVWA uses Playwright
(see `package.json`). Everything else needs only the Go binary.

## 🧪 Testing

Vulnora does not ship a vulnerable PHP lab. The Go test suite uses narrowly
scoped fixtures under `internal/testfixtures/`:

```bash
go test ./... -count=1
```

For demonstrations, use your own isolated, authorized environment such as
DVWA. Authorization and request budgets still apply.

## 🗺️ Project status

Vulnora is in the **1.0 release-candidate** stage. Release candidates are
published as GitHub pre-releases with signed release metadata.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). The rules
for responsible testing are in [SECURITY.md](SECURITY.md).

## 📜 License

Apache License 2.0. See [LICENSE](LICENSE).

<div align="center"><sub>Built for authorized security testing only.</sub></div>
