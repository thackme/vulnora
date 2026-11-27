# Vulnora v0.13: Authentication contexts and evidence correlation

- Adds `auth_context: anonymous|configured` on `http.request` YAML/JSON steps. `configured` is the default and uses the manually supplied CLI cookie; `anonymous` omits it. No credentials are recorded in reports.
- Adds reusable `response.auth_context_difference` operation for comparing response status and body in controlled contexts. It only establishes a difference, not an authorization vulnerability.
- Observations now report `status: observed` on success (legacy `potential` observation workflow declarations remain loadable).
- Evidence comparison records include `input_step` and `baseline_step`, with HTTP status and SHA-256 response fingerprints. No raw response bodies or cookies are stored in these records.
- The workflow validator rejects a `confirmed` result based solely on an authentication response transition/difference; observations cannot grant capabilities.
- Adds `examples/auth-context/comparison.yaml` and `lab/session-context.php` for safe local testing.
- All existing operation identifiers and CLI flags remain usable. This release adds 1 operation, for 21 registered operations.
- Important limitation: a response difference does not establish user identity, authorization correctness, or a security flaw. It requires manual interpretation and controlled scenarios.
- This release has no automatic exploit chaining and makes no GitHub changes.
