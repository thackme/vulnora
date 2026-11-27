# Vulnora v0.66: First-class approved DVWA SQL workflow

## Scope

This release connects standard Go operations, rather than invoking `auth-workflow` or `auth-sql-check`, in a **fixed 14-step, observation-only DVWA lab workflow**. It is **not** unrestricted authenticated application support.

## New operations

- `auth.dvwa_security_low`: requires a prior verified workflow login; GETs the approved `/dvwa/security.php` page, submits its unique HTML POST form with `security=low` once and GETs the page again to independently confirm Low. Fails closed when unavailable or ambiguous.
- `http.form_get_url`: derives one GET form action with the `id` input and `Submit` control from a previously received HTML response. Does not send HTTP requests.

The existing `auth.form_login`, `auth.verify_session`, `http.request`, `http.parameter_replace` and `verify.sql_semantic_controls` operations provide the rest of the workflow.

## Required controls

- Run `scan` only with `-authorize-lab -active -scope path -auto-probes=false` and target `http://<approved-private-IPv4>/dvwa/`. This release also supports loopback for testing.
- Use only the **single** bundled `examples/first-class-dvwa/semantic-sql.json` workflow. Workflow validation enforces a fixed 14-step sequence, exact prerequisite dependencies and fixed four-control inputs (known `1`, true `1' AND '1'='1`, false `1' AND '1'='2`, missing `99999`).
- Credentials are read from `VULNORA_USERNAME` and `VULNORA_PASSWORD`, never embedded in workflows or reports.
- Cookies are isolated for each workflow; authentication, security setting, form and SQL requests share the same cookie jar.
- Security settings change is the only approved state-changing POST after login. GET SQL controls are separately budgeted and never followed through an authentication redirect.
- Semantic evidence is observation-only and does not assert broader database access, arbitrary data extraction, or production exploitability.
- Form action and authenticated verification must stay within the `/dvwa/` path and approved origin.

## Windows validation

```powershell
.\vulnora.exe plan -workflows examples/first-class-dvwa

.\vulnora.exe scan `
  -u http://192.168.189.128/dvwa/ `
  -scope path -active -authorize-lab -auto-probes=false `
  -workflows examples/first-class-dvwa `
  -workflow-ids approved-dvwa-first-class-sql-observation `
  -max-pages 3 `
  -output dvwa-first-class-v066.json
```

Use the same DVWA credentials already tested with `auth-workflow`, stored in the two environment variables. If the DVWA version or form structure differs, the result should fail conservatively and the full workflow must be reviewed. Do **not** supply session IDs in conversation or share credentials.

Expected (if the fixture semantics and approved DVWA form match): one `observed` semantic SQL differential, record counts `[1,1,0,0]`, zero confirmed vulnerability findings from this workflow. The existing generic scanner may emit separate *potential* informational findings.

## Evidence and limitations

The workflow runs through `scan` and standard Go operation registry. The standalone `auth-workflow` command remains unchanged as a compatibility fallback. This is a **specific, allowlisted DVWA integration**, not full arbitrary YAML-generated penetration testing. No LLM integration is included.

Validation: full `go test ./...`, `go vet ./...`, fixed-workflow/authorization regression tests, simulated DVWA session/security/SQL integration, and Windows AMD64 build passed. Actual Metasploitable DVWA execution remains pending Windows validation.
