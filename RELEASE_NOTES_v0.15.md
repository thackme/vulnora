# Vulnora v0.15: Multi-context authentication diagnostics

- Added named cookie authentication contexts via `-auth-contexts` JSON file referencing environment variables. Maximum eight named contexts, validated before scanning.
- `http.request` now accepts named `auth_context` identifiers without changing legacy `anonymous` and `configured` behavior.
- Added `response.role_marker_exclusive` as a **diagnostic-only** operation. It compares an application-defined marker in two different named or legacy contexts; it cannot assert a confirmed vulnerability or grant capabilities.
- Added `lab/role-context.php`, `examples/role-context/role-comparison.yaml` and `auth-contexts.example.json` (outside workflow folders).
- Added regression coverage for named session isolation, missing contexts, invalid environment variables, negative role-match cases and credential redaction.
- Preserved all prior 23 operations, workflows and CLI options.

## Security and limitations

- Only use authorized test sessions. The fixture is a simulation, not real role verification.
- No automatic login, secret discovery, session hijacking, IDOR exploitation or access-control bypass testing is implemented.
- Never commit real session tokens. Environment variables and local process memory still require machine-level protection; CLI reports should be reviewed before sharing.
- All workflow HTTP requests remain subject to host/path scope and HTTP method safeguards. POST still requires `-active`.
- Version built and tested with Go on Linux; Windows amd64 executable cross-compiled. Windows local validation is pending.
