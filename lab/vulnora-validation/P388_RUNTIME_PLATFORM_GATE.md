# P388 — R2/P13 runtime fixtures and P14 offline platform gate

This repair restores the missing launch artifacts referenced by the **existing**
`lab/r2cgi/compose.yaml` and `lab/r2fpm/compose.yaml`:

- `lab/r2cgi/Dockerfile`, `lab/r2cgi/lighttpd.conf`
- `lab/r2fpm/nginx/default.conf`, `lab/r2fpm/fpm/pool.conf`

These are controlled **PHP-CGI** and **PHP-FPM** compatibility fixtures.
They do **not** pin a CVE-affected PHP version, demonstrate CGI argument
injection, or establish native memory-exploitation capability. Do not promote
an observed runtime configuration to a confirmed CVE.

## Runtime validation on a Docker-enabled Windows/WSL/Linux host

From the repository root, with Docker Compose installed:

```sh
docker compose -f lab/r2cgi/compose.yaml up -d --build
docker compose -f lab/r2fpm/compose.yaml up -d
# Both services must report actual SAPI values (cgi-fcgi, fpm-fcgi).
go run ./tools/r2cgi -fixture lab/r2cgi -output p388-r2-cgi.json
go run ./tools/r2fpm -fixture lab/r2fpm -output p388-r2-fpm.json
go run ./tools/r2dual -root . -output p388-r2-dual.json
# Stop immediately after capturing the bounded evidence:
docker compose -f lab/r2cgi/compose.yaml down
docker compose -f lab/r2fpm/compose.yaml down
```

*Do not expose these fixtures beyond loopback.* If a runtime tool has different
flags on your branch, check `go run ./tools/r2cgi -h` / `r2fpm -h` before the run.
A working Docker build and the requested SAPI values must be verified on your
host: this package's authoring environment did not have Docker.

## P14 — Same saved scan, native platform offline comparison

Use one **identical** saved scan JSON on both systems. First on Windows:

```powershell
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs .\p388-r3-results\p387-scan.json -output .\p388-win-report.json
```

Copy the **same** `p387-scan.json` to Linux or WSL, then execute:

```sh
go build -o vulnora-linux ./cmd/vulnora
./vulnora-linux evidence-report -inputs p387-scan.json -output p388-linux-report.json
python3 lab/vulnora-validation/compare_reports.py p388-win-report.json p388-linux-report.json
```

The comparator rejects missing expected sections, different CVSS and
exploitability fields, divergent workflow decisions and finding counts. It
normalizes only ephemeral literal `127.0.0.1` port numbers. Matching reports
prove **offline reporting equivalence** on identical evidence, not equivalence
of native scanner behavior or runtime vulnerability applicability. Cross-platform
live scanning still needs separate native evidence if required by P14.

For development validation:

```sh
cd lab/vulnora-validation && python3 -m unittest -v test_compare_reports.py
```

## Honest P388 acceptance boundaries

- **R2**: actual PHP-CGI/FPM execution not yet run in this authoring environment;
  genuine CVE-affected runtime reproduction separately required.
- **P13**: fixture configurations restored; real multi-deployment validation pending.
- **P14**: offline comparison tool verified; Windows/Linux same-input report
  comparison and any necessary native scan comparison pending.
- Do not count these repairs as formal approval of the original 31 requirements.
