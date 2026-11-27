# Vulnora v0.41: Target-Aware Discovered GET Assessment

- Added opt-in profile `discovery` criteria with exact GET parameter name and optional path suffix.
- Discovered URLs and GET form fields determine whether a profile workflow is applicable.
- `for_each: get_parameter` workflows probe only candidates matching those criteria.
- Nonapplicable profiles report `not_applicable` and the skip reason; no active probe is sent.
- POST forms remain excluded; no general automatic exploitation or unapproved submissions.
- Added `stats.workflow_http_gets` to expose workflow GET traffic separately from probe-attempt counts.
- Included `profiles/php-lab-discovered-get.json` using the existing benign reflection workflow.
- All existing v0.40 profiles and exact workflow selection remain supported.
- Regression tests cover exact field matching, path matching, POST exclusion and profile validation.
- Go test, vet, localhost positive and negative PHP smoke tests and Windows cross-build pass.

## Validation on Windows

Run `php -S 127.0.0.1:8080 -t lab`, then:

```powershell
.\vulnora.exe plan -profile profiles/php-lab-discovered-get.json
.\vulnora.exe scan -u http://127.0.0.1:8080/ -scope path -active -profile profiles/php-lab-discovered-get.json -output discovered-get.json
.\vulnora.exe scan -u http://127.0.0.1:8080/fi-secure/ -scope path -active -profile profiles/php-lab-discovered-get.json -output discovered-get-skipped.json
```

The first scenario is expected to record one `observed` reflection, not confirmed XSS.
The second is expected to record `not_applicable` with no active probes.
