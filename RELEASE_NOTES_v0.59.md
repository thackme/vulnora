# Vulnora v0.59: Explicit DVWA Low-Security Session Verification

## Goal

Address the real Metasploitable DVWA case where an authenticated SQL-module verification returned no stable true/false differential while the DVWA security cookie was set to `high`.

## Changes

- Optional `auth-sql-check -security-level low`, supported only when `-authorize-lab` and `-active` are given, and only for approved private-IPv4 lab targets.
- Reuses the authenticated PHP session established during login and explicitly overrides only the `security` cookie to `low` in the **in-memory cookie jar**. No supplied PHP session ID is needed.
- Performs one bounded read-only GET of the **authenticated** `/dvwa/security.php` security settings page (or explicitly supplied `-security-verify-url` ending in `/security.php`).
- Requires explicit page evidence that `low` is the current security level. A cookie written into the jar by itself does not establish server-side acceptance.
- If the setting is not verified, the four SQL probes are **not sent**. The JSON contains `security_assessment.outcome=unverified` and `sql_assessment.outcome=inconclusive`, `requests=0`.
- If verified, retains the v0.58 bounded four-GET assessment and conservative `differential_observed` / `inconclusive` classification. A differential alone does not establish SQL injection.
- No cookies, PHP session IDs, passwords, request bodies or test values are written to JSON.

## Windows example

Use credentials from local environment variables (`VULNORA_USERNAME` and `VULNORA_PASSWORD`). **Do not send PHPSESSID to ChatGPT or save it in a report.**

```powershell
.\vulnora.exe auth-sql-check `
  -u http://192.168.189.128/dvwa/ `
  -login-url http://192.168.189.128/dvwa/login.php `
  -verify-url http://192.168.189.128/dvwa/index.php `
  -security-level low `
  -security-verify-url http://192.168.189.128/dvwa/security.php `
  -sql-endpoint http://192.168.189.128/dvwa/vulnerabilities/sqli/ `
  -sql-param id -reference-id 1 -missing-id 99999 `
  -authorize-lab -active -max-pages 15 `
  -output dvwa-auth-sql-v059.json
```

Expected security outcome: `verified` if this particular DVWA version's security settings page explicitly shows Low; otherwise `unverified` and zero SQL checks. The SQL outcome cannot be predicted in advance.

## Test coverage

- Low-cookie change after authenticated login is visible to a simulated DVWA security settings page.
- Authenticated setting verification precedes all SQL probes.
- A security page that still reports High suppresses SQL probes.
- Lack of active approval, or an unsupported level, blocks before network access.
- Low-level page parser handles explicit current-level text and selected-option state.
- Full Go regression suite, vet and Windows cross-build.

## Limitations

The security setting parser supports explicit indications on server-rendered DVWA pages and can mark other versions `unverified`. Do not reinterpret an unverified value as successful configuration. External applications are not yet supported for automated security-level overrides, and this feature is not an authorization bypass. Never run these controlled SQL checks against systems without permission.
