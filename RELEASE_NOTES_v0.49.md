# Vulnora v0.49: Integrated assessment planning

## Scope

This version adds `assessment-plan`, a **non-exploitative** command that combines the v0.47 offline readiness state with optional v0.48 read-only HTTP endpoint preflight. It NEVER runs vulnerability workflows. A subsequent explicit `scan -active` remains necessary for verification.

## Commands

Offline only (no network):

```powershell
.\vulnora.exe assessment-plan -profile profiles/php-lab-portable-binding-example.json
```

Check approved localhost endpoints with only bounded GETs:

```powershell
.\vulnora.exe assessment-plan `
  -profile profiles/php-lab-portable-binding-example.json `
  -u http://127.0.0.1:8080/verification/ `
  -active -preflight `
  -fi-canary canary.txt `
  -fi-marker VULNORA_CANARY_SAFE_2026_ABC `
  -output assessment-plan.json
```

## Decision model

- `needs_approval`: no explicit active-check authorization; no network requests.
- `needs_canary`: missing file-read test configuration.
- `not_preflighted`: configuration accepted offline, endpoint still unchecked.
- `eligible_for_controlled_verification`: a reachable GET endpoint exposed an input-name hint. NOT evidence that verification will succeed, nor a finding.
- `needs_input_confirmation`: the endpoint gave 400/422 or did not expose a matching input name.
- `blocked`: endpoint missing, redirect not followed, authentication required, or out of path scope.
- `manual_review`: other incomplete or inconclusive endpoint states.

## Security

Endpoint preflight is explicitly opt-in using `-preflight -active`, limited to approved loopback hosts, uses only baseline GET requests, sets 64 KiB response caps, defaults to five-second timeout, does not follow redirects, and uses no proxy. No forms submitted, no test payloads, no secrets printed. `-output` writes JSON with mode 0600 on supported filesystems. Readiness and preflight state never assert vulnerability absence or presence.

## Validation

Go tests and `go vet` passed. Windows amd64 executable cross-compiled. Local PHP integration returned an eligible file-read input hint (HTTP 200) and a SQL input requirement (HTTP 422) without active testing. The windows interactive validation remains pending.

## Limitations

This is a **planning command**, not an automatic orchestration/exploitation engine. It does not check SQL driver presence, runtime dependencies, or actual request semantics. The next scan must be explicitly authorized. Existing v0.48 commands and profiles remain available.
