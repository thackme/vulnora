# Vulnora v0.37: Evidence-based capability correlation

- Added `capability_links` report section for workflow prerequisites, with distinct `verified_dependency`, `blocked`, `not_verified`, and `resource_mismatch` outcomes.
- A verified dependency requires a current-scan confirmed producer capability and independently verified downstream evidence against the **same origin and path**.
- Capability links describe evidence prerequisites, **not automatic exploitation, privilege escalation, or compound impact**.
- Added `examples/php-file-read-chain`: reuses existing file-read and traversal canaries. Requires a verified read before running a second, controlled parent-directory check.
- Redacts sensitive parameter values from exported checked URLs, finding URLs, endpoints, forms, capability sources and assessment results. Internal requests remain unchanged.
- No new Go operation, automated arbitrary payloads, or external exploitation introduced.

## Validate

```powershell
php -S 127.0.0.1:8080 -t lab
.\vulnora.exe scan -u http://127.0.0.1:8080/fi/ -scope path -active -auto-probes=false -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC -workflows examples/php-file-read-chain -output php-file-read-chain.json
.\vulnora.exe scan -u http://127.0.0.1:8080/fi-secure/ -scope path -active -auto-probes=false -fi-canary canary.txt -fi-marker VULNORA_CANARY_SAFE_2026_ABC -workflows examples/php-file-read-chain -output php-file-read-chain-secure.json
```

Expected: vulnerable scan has `verified_dependency`, two verified capabilities and one consolidated confirmed finding. Secure scan has `blocked`, zero confirmed file-read findings, and dependent workflow skipped. No claim of a multi-vulnerability exploit chain.
