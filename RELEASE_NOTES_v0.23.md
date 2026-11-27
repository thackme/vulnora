# Vulnora v0.23: Unified Assessment Outcomes

## Additive changes
- New `assessment_results` JSON array consolidates findings, observations and skipped workflows under a shared outcome vocabulary.
- Session timeout assessments preserve policy result and reason (`secure`, `violation_candidate`, `inconclusive`) and include provenance via operation names.
- Confirmed authorization conditions scoped to a configured lab policy are represented as `verified_configured_condition` in the normalized layer; `production_identity_unverified` is explicit.
- Terminal now prints policy assessments and reasons alongside the existing output.
- All 35 operation identifiers, YAML/JSON workflow formats, existing JSON findings and CLI flags remain compatible.

## Windows verification

Start the lab: `php -S 127.0.0.1:8080 -t lab`

In another terminal:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active `
  -workflows examples/session-absolute-timeout `
  -output absolute-timeout.json
```

The `assessment_results` section should show a `secure` diagnostic result
for the absolute-timeout lab, with its reason and evidence operation names.
Try `examples/session-idle-timeout` for the idle case.

## Interpretation
No new vulnerability detector or exploitation workflow is introduced in this release. A `secure` result only means the *specific configured test condition* passed; it does not certify an application. Findings and observations remain the source records.
