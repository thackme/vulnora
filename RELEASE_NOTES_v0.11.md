# Vulnora v0.11: Explicit HTTP requests and session-response operations

## Added

- `http.request` operation, with validated `GET`/`POST`, bounded literal request body, one restricted custom header, origin/path scope enforcement, inherited CLI session cookie, and `-active` requirement for POST.
- `response.auth_challenge` operation for HTTP 401/403 or login/signin redirects.
- `response.cookie_secure` and `response.cookie_httponly` operations for inspecting named `Set-Cookie` attributes.
- `examples/http-session/local-post.yaml` and `lab/echo.php` for a safe, opt-in POST demonstration.
- Unit tests for positive and negative cookie attributes, POST opt-in gating, cookie propagation, and out-of-scope request rejection.

## Compatibility

- 18 registered Go operations (14 previously existing + 4 new), unchanged legacy workflows and flags.
- YAML accepts optional step keys `method` and `body`; JSON supports the same fields.
- Existing FI canary verification and assessment-state logic are preserved.

## Boundaries and caveats

- There is **no automatic POST form submission**; only explicit workflow requests make POST calls.
- POST requests may have application side effects. Use only an approved test target with `-active` and safe workflow bodies.
- A cookie flag observation or auth redirect is not itself proof of an exploitable vulnerability.
- Authentication uses the CLI `-cookie` input; no login automation, CSRF token extraction, session manager, OAuth or browser automation yet.
- The request operation supports one allowlisted header; its body is literal text up to 2048 bytes.
- The central request counter counts actual outgoing HTTP dispatches. Active request totals include POST attempts.
- The existing report may still contain sensitive URL query parameters; review reports before sharing.

## Local validation

`go test ./...` passed, Windows amd64 cross-compilation succeeded, and the demonstration generated `local-post-observation` against the bundled localhost PHP echo endpoint.
