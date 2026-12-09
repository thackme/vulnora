# Scan limits

`vulnora scan` bounds every run with three limits. Two of them can be
switched off with an explicit `0`; the third is a hard safety cap that can
be raised within a ceiling but never removed.

| Flag | Default | `0` means | Range | What it bounds |
|---|---|---|---|---|
| `-max-pages` | 10 | unlimited (explicit opt-in) | 0 or more | HTML pages the crawler visits. Not a request ceiling. |
| `-max-requests` | 0 | unlimited | 0 or more | Every HTTP request, including redirects, probes and workflow requests. |
| `-max-active-requests` | 20 | the default (20) | 1 to 90 | Requests that carry controlled test input (active probes and workflows). |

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

## The active-request cap

`-max-active-requests` is a safety limit on intrusive traffic and has no
unlimited setting:

- `0` (or omitting the flag) selects the default of 20.
- Values from 1 to 20 work on any scan.
- Values from 21 to 90 additionally require `-active -authorize-lab
  -scope path` and a finite `-max-requests` that is at least as large.
- Values above 90 are rejected.

Passive (discovery-only) scans never send active requests, so the cap does
not change their behaviour.

## Interactive menu

The SCAN PROFILE menu has an **Unlimited (no page or request limit)** choice,
offered for every scan type:

- **Full Automatic and Vulnerability-Based:** no page limit, the maximum
  active cap of 90, and a total request budget of 100,000. The engine and its
  bounded lab proofs need a finite total to reserve their requests against, so
  the menu passes this very large ceiling instead of `0`; with a true `0`,
  active budgets above 20 are refused and the lab proofs are skipped. No lab
  scan comes close to 100,000 requests, so in practice every page and test
  runs.
- **Passive (discovery-only):** no page limit and no request limit (`0` and
  `0`). Passive scans send no active requests.

The launch screen shows `unlimited` for those limits.

The custom scan profile follows the same rules:
maximum pages and maximum requests accept `0` for unlimited, and maximum
active requests stays between 1 and 90. Unlimited requests with more than 20
active requests is passed to the engine as the 100,000 ceiling.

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

# Authorized lab, higher active budget (cap still applies)
vulnora scan -u http://127.0.0.1:8080/ -scope path -active -authorize-lab -max-pages 0 -max-requests 400 -max-active-requests 90 -output scan.json
```
