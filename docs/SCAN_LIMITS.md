# Scan limits

`vulnora scan` bounds every run with three limits. By default all three are
finite. Each one accepts `0` as an explicit opt-in to unlimited; removing the
active-request limit also needs `-active -authorize-lab -scope path`.

| Flag | Default | `0` means | Range | What it bounds |
|---|---|---|---|---|
| `-max-pages` | 10 | unlimited | 0 or more | HTML pages the crawler visits. Not a request ceiling. |
| `-max-requests` | 0 | unlimited | 0 or more | Every HTTP request, including redirects, probes and workflow requests. |
| `-max-active-requests` | 20 | unlimited (needs `-active -authorize-lab -scope path`) | 0, or 1 to 90 | Requests that carry controlled test input (active probes and workflows). |

## Unlimited crawl and request budgets

- `-max-pages 0` crawls every in-scope page the scanner can reach. The
  internal crawl-queue limit (20 queued URLs per allowed page) is lifted too.
- `-max-requests 0` removes the total request ceiling. This is the default,
  because passive scans are already bounded by `-max-pages`.
- Setting both to `0` removes every crawl bound. The scan prints a warning
  and runs until the in-scope site is exhausted, so use it only on targets
  you are authorized to test and that are small enough to finish. Sites with
  generated links (calendars, paging, session IDs in URLs) can produce very
  long crawls; prefer a finite `-max-requests` there.
- Negative values are rejected.

Several lab-specific proofs (R3 upload, R6 SQLite, R2 progress, and others)
need a finite `-max-requests` so their reserved budget can be checked before
they start. With `-max-requests 0` those proofs are skipped and the report
says why.

## The active-request limit

`-max-active-requests` limits intrusive traffic:

- Omitting the flag uses the default of 20.
- Values from 1 to 20 work on any scan.
- Values from 21 to 90 additionally require `-active -authorize-lab
  -scope path` and a finite `-max-requests` that is at least as large.
- `0` removes the limit. It requires `-active -authorize-lab -scope path`
  and prints a warning. Every active check still stops after its own small,
  fixed number of requests, so an unlimited budget does not make any single
  check run forever.
- Negative values and values above 90 are rejected.

Passive (discovery-only) scans never send active requests, so this limit does
not change their behaviour.

## Interactive menu

The SCAN PROFILE menu has an **Unlimited (no page, request or active limit)**
choice, offered for every scan type:

- **Full Automatic and Vulnerability-Based:** the user must first type
  `UNLIMITED` to confirm they are authorized to run an unlimited active scan
  of the target. Anything else returns to the profile menu. The scan then
  runs with no page limit and no active-request limit (`-max-active-requests
  0`). For the total, the menu passes a ceiling of 1,073,741,824 requests
  rather than `0`, because the bounded lab proofs reserve their requests
  against a finite total and are skipped with a true `0`. No scan comes close
  to that ceiling.
- **Passive (discovery-only):** no page limit and no request limit (`0` and
  `0`), with no confirmation, because passive scans send no active requests.

The launch screen shows `unlimited` for each removed limit.

The custom scan profile follows the same rules: maximum pages and maximum
requests accept `0` for unlimited, and maximum active requests accepts 1 to 90
or `0` for unlimited. A saved or custom profile with unlimited active requests
asks for the same `UNLIMITED` confirmation before an active scan.

## Other commands

`auth-discover`, `auth-sql-check` and `auth-workflow` crawl while logged in
to a private lab. Their `-max-pages` stays capped at 20 (default 10 or 15), because
every page is a logged-in request against the lab session. Those commands are
fixed-budget lab helpers, not the general scan, and are unchanged.

## Examples

```bash
# Default bounded passive scan
vulnora scan -u https://example.com -scope host -output scan.json

# Crawl the whole site, but stop after 2000 requests
vulnora scan -u https://example.com -max-pages 0 -max-requests 2000 -output scan.json

# Authorized lab, highest numeric active budget
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-pages 0 -max-requests 400 -max-active-requests 90 -output scan.json

# Authorized lab, no active-request limit
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-pages 0 -max-requests 100000 -max-active-requests 0 -output scan.json
```
