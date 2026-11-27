# Vulnora v0.12: Form Encoding, HTTP State Transitions and Diagnostic Observations

## Added

- `http.form_encode`: turns bounded, static form data into canonical URL-encoded data. The result can be supplied to `http.request` using `body_input`.
- `response.auth_transition`: compares a baseline 401/403 response with a later 2xx response. It is a status transition observation only, not proof of authorization or vulnerability.
- Workflow `kind: observation` (or JSON `"kind": "observation"`). Diagnostic observations are reported in a separate `observations` collection and do not count as vulnerabilities.
- HTTP request method and content-free SHA-256 fingerprints for successful response comparison and controlled verification evidence.
- Harmless `auth-check.php` PHP lab fixture, plus form-encoding and status-transition example workflows.

## Compatibility and limitations

- Existing operation names remain unchanged. Total operations: 20.
- Existing workflows without `kind` continue to be treated as vulnerability workflows.
- Explicit workflow POST still requires `-active` and is checked against target scope, allowed headers, and request budgets.
- `response.auth_transition` does not infer an authenticated identity or access control bypass. The demo does not award capabilities.
- The form encoder accepts fixed YAML/JSON `body` strings only. Arbitrary file uploads, JavaScript execution, browser-state handling, session cookies creation, and vulnerability chaining are not implemented.
- A full browser-grade authenticated versus anonymous comparison remains future work; the current status-transition operation is deliberately narrow.

## Tests

- Existing Go regression tests and targeted unit tests for form encoding, malformed form input, conservative auth transition, and invalid observation definitions pass.
- Windows amd64 build succeeds.
- PHP local smoke test produced two vulnerability findings and three separate diagnostic observations from `examples/http-session`.
