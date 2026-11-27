# Vulnora v0.52: Method-Aware Discovery and Windows JSON Compatibility

## Scope
This release improves offline input mapping for authorized localhost PHP assessments. It **does not add POST vulnerability execution**, automated authentication, or CSRF token replay.

## Changes
- `binding-map` now exposes both GET and POST form fields, grouped by HTTP method, endpoint and parameter. Query strings remain GET-only.
- The existing GET-only verification workflows can be rebound to discovered GET inputs only. POST candidates have `execution_supported: false` and cannot be selected for these workflows.
- POST fields include `requires_state_review` and `state_hints`, including a conservative heuristic for common CSRF/nonce field names. This is a name-based hint only, not proof of token semantics.
- A discovery report with only POST inputs reports `unsupported_post_only`, not `manual_selection_required` for GET-only workflows.
- Input JSON files for profiles, workflows, binding selections, discovery reports, and assessment reconciliation now accept UTF-8 with or without a leading BOM. Other encodings are rejected.
- Query/form candidates from out-of-scope URLs continue to be excluded.
- No new network or POST requests are made by `binding-map`.

## Windows test

```powershell
.\vulnora.exe binding-map -profile profiles/php-lab-portable-binding-example.json -report discovery.json -output binding-candidates.json
.\vulnora.exe binding-map -profile profiles/php-lab-portable-binding-example.json -report discovery.json -selections binding-selections.json -output-profile profiles/php-rebound.json
.\vulnora.exe plan -profile profiles/php-rebound.json
```

Previously observed BOM-prefixed `binding-selections.json` should now load without manual cleanup. The existing bundled verification fixture has GET forms; to inspect POST candidates, scan an **authorized local** PHP application with POST forms and use its completed discovery report.

## Limitations and next milestone
POST binding is **discovery-only**. State hints do not capture or reuse tokens, and state-changing forms are never submitted by this release. Future releases should add non-destructive explicit approval, test-safe POST configuration, session handling and independent-application regression tests before claiming real-world readiness.
