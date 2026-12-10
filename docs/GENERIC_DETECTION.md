# Generic detection on any authorized site

Vulnora's detection is designed to produce evidence on **any authorized
target**, not only the bundled fixture lab. This document lists what each
mentor area (R1–R9) detects generically, how, and how results are classified.

## Safety model (applies to everything below)

- **Authorized scope only.** Requests stay within the target scope you pass;
  out-of-scope URLs are never contacted.
- **No weaponized payloads.** Generic detection reads evidence the application
  already exposes — error signatures, reflected markers, response
  differentials, attack surfaces — rather than sending destructive or
  data-extracting attacks.
- **Request caps.** Active checks respect `-max-requests` and the active-request
  budget (1-90, or unlimited only by explicit opt-in; see [SCAN_LIMITS.md](SCAN_LIMITS.md)).
- **Conservative classification.** A detector reports:
  - `observed` — an attack surface exists (e.g. a file-upload form).
  - `potential` — an indicator consistent with the weakness was seen, but
    exploitation is not proven.
  - `confirmed` — the response itself proves the effect (e.g. a leaked system
    file), with a bounded, non-destructive verifier.
- **Evidence is redacted.** Raw request input and response bodies are never
  copied into findings; detectors describe the signature they matched.

## Coverage matrix

| Area | What runs on any site | Signal | Default class |
|------|----------------------|--------|---------------|
| **R1** File inclusion (LFI/RFI) | `file-inclusion-indicator` | `Failed opening … for inclusion`, `failed to open stream` near an include/require, stream wrappers (`php://`, `data://`, `phar://`), `URL file-access is disabled` | potential |
| **R2** Known CVEs / version exposure | advisory engine + NVD ranges | Disclosed PHP version matched against curated + NVD CPE ranges | potential/observed |
| **R3** File upload | `file-upload-surface` | `input type=file` / `multipart/form-data` form, with/without client accept filter | observed |
| **R4** Insecure deserialization | `deserialization-indicator` | Serialized PHP object/array in a cookie or body (`O:`/`a:`), `unserialize()` / `__PHP_Incomplete_Class` errors | potential (high if in a cookie) |
| **R5** Command injection | `command-exec-indicator` | Shell error output (`command not found`, `not recognized`), disabled command-function warnings, `uid=/gid=` output | potential (confirmed on `id` output) |
| **R6** SQL injection | `php-error-disclosure` + SQL error differential | SQL error signatures and 5xx differentials on existing inputs | potential |
| **R7** Path traversal | `path-traversal-indicator` | Filesystem errors (`No such file or directory`, `open_basedir`) tied to file functions; leaked passwd/ini signatures | potential (confirmed on leaked system file) |
| **R8** Session / cookies | `session-cookie-flags` | Session-like `Set-Cookie` missing HttpOnly / Secure / SameSite | confirmed (attribute observed) |
| **R5** CVE-2024-4577 (PHP-CGI, Windows) | `php-cve-2024-4577-detection` | Affected PHP version + Windows host signal (+ CGI SAPI if disclosed). Detection only, see [CVE_DETECTION.md](CVE_DETECTION.md) | potential |
| **R5** CVE-2017-9841 (PHPUnit) | `php-cve-2017-9841-detection` | Reachable eval-stdin.php path, or affected PHPUnit in web-reachable Composer metadata (`-component-manifests`). Detection only | potential |
| **R9** Configuration exposure | header & phpinfo checks + example workflows | Missing security headers, phpinfo, display_errors, exposed composer files | potential/observed |

## What stays lab-demonstrated

Confirmed *exploitation* (an actual SQL boolean oracle, a stored web shell, a
bounded command-execution canary) is demonstrated against the authorized
fixture lab and DVWA/Mutillidae through the `verify.*` operators. On an
arbitrary site the generic path reports **potential with the evidence it saw**
— the correct, non-destructive behavior for an assessment tool. Point those
bounded verifiers at a target you are authorized to exploit to upgrade a
`potential` to `confirmed`.

## Adding a new generic check

Two routes, both without touching the core:

1. **Passive detector (any site, no new requests):** add a `Module` to
   `internal/scanner` and register it in `BuiltinModules()`. See
   `internal/scanner/generic_indicators.go` for the pattern — each module reads
   one crawled `Response` and returns `Finding`s.
2. **Workflow file (targeted, composes operators):** write a YAML/JSON workflow
   using the operator catalog (`vulnora operators`) and matchers. See
   `docs/WRITING_WORKFLOWS.md` and `examples/workflows/`.
