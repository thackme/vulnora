# Vulnora v0.10.1: Semantic Finding Consolidation

This is a detection-accuracy maintenance release based on v0.10. All 14 registered Go operation names and CLI arguments are unchanged.

## Changes

- Optional `vulnerability_id` supported in legacy JSON rules and YAML/JSON workflows. It is a stable classification key, not a vulnerability claim by itself.
- The legacy phpinfo rule and `examples/analysis/phpinfo-signature.yaml` use `php.configuration_exposure`; they now consolidate into **one** finding for the same URL and parameter.
- Known earlier rule IDs remain mapped for backward compatibility, including the v0.10 phpinfo signature.
- Consolidated results include `detected_by` with the original rule/workflow IDs, combined text evidence, and distinct structured evidence records.
- Same-class observations on **different paths or parameters remain separate**.
- A potential observation cannot upgrade status to confirmed or supply a verified capability. Confirmed findings remain confirmed when merged with weaker signals.
- Distinct structured proof records are compared by all fields, including HTTP status and fingerprints, instead of operation name alone.

## Limitations

- Matching relies on shared vulnerability IDs (or explicit legacy aliases) and canonical URL paths. It does **not** infer semantic equivalence of arbitrary third-party descriptions.
- The phpinfo rule and signature still generate **potential** observations. A distinct verified response is required for a confirmed finding.
- Capability provenance is granted by the assessment engine, not by finding deduplication.
- This release does not introduce vulnerability-chain execution or broaden active exploit testing.

## Validation

- `go test ./...` including secure phpinfo fixture, negative capability merge, YAML/JSON parsing, and cross-detector merge.
- PHP localhost lab: 2 findings for analysis (`PHP technology`, `phpinfo exposure`) instead of 3; 2 findings for FI scan including one confirmed controlled canary.
- Windows amd64 cross-compilation, ZIP integrity verification.

## Quick test

```powershell
php -S 127.0.0.1:8080 -t lab
```

In a second terminal:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -workflows examples/analysis -output analysis.json
```

Check that the phpinfo finding contains `detected_by: ["phpinfo-exposed", "phpinfo-signature-v010"]` and appears once.
