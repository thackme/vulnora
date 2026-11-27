# Vulnora v0.14: Session Marker Diagnostics

- Preserves v0.13 CLI behavior, request auth contexts, workflow names and existing 21 operations.
- Adds `response.auth_marker_observed` and `response.session_continuity_observed` in `internal/operations/response/auth_proof.go` (23 registered operations total).
- Adds workflow examples for controlled session-marker comparison and repeated-request observation.
- Adds a local PHP fixture `lab/session-proof.php`.
- Extends YAML/JSON workflow validation to reject missing baseline or marker and to prevent either new diagnostic operation from independently confirming a vulnerability.
- Extends evidence correlation (request method, statuses, SHA-256 response-body fingerprints, workflow step references).
- Adds positive and negative regression tests for absent marker, public marker, and cookie-safe reporting.
- Go tests, Windows cross-compilation, local PHP smoke test and no-cookie smoke test passed.

**Limitations:** This version does not identify users, validate session ownership, check multi-role authorization, or confirm authentication bypass. The session-continuity marker check alone cannot distinguish public content from authenticated content. This release does not implement a second independent authenticated account context.
