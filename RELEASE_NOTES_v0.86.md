# Vulnora v0.86: DVWA Reflected HTML Injection Validation

## Scope

Adds the `dvwa-xss-reflect` CLI command to evaluate the **reflected-HTML portion** of the XSS assessment against an authorized DVWA PHP lab. This release does **not** claim to verify JavaScript execution or confirm a browser-executable XSS vulnerability. The narrower classification is intentional.

## Validated controls

- Explicit `-authorize-lab -active` required.
- HTTP private/loopback IPv4 lab root ending `/dvwa/` required.
- Session cookies supplied only through a named environment variable, including `PHPSESSID` and matching `security=low|high`.
- Authenticate and verify the effective DVWA security level before and after assessment.
- Confirm approved `GET name` form before sending assessment inputs.
- Four bounded GET controls: baseline text, inert `<b>` markup, inert `<i>` markup, baseline repeat.
- One security preflight request, one form discovery request, four controls, one security postflight: **seven requests maximum**.
- Store response SHA-256 and whether each markup string returned unescaped or HTML encoded. Never export cookies, payloads, or response bodies.
- Report `raw_html_reflection_observed` and a **Reflected HTML injection** finding only if both harmless markup probes reflect verbatim and baseline controls pass.
- Report `not_demonstrated` if either raw markup probe is absent. Fail closed on authentication/level changes and other incomplete evidence.

## Limitations

A raw substring in HTML source does not establish browser DOM interpretation or JavaScript execution. A page may place the reflected text in a comment, script string, or another non-executing context. The JSON report **must not be cited as confirmed XSS**. Browser-side execution proof requires a separately approved follow-up validation procedure. Tests currently cover only DVWA's GET `name` input. No arbitrary PHP website support is claimed.

## Automated validation

- Unit/integration regression tests: Low raw markup reflection, High escaped markup, encoded Low negative control, security-level drift, missing GET form, and authorization/network target guards.
- Full `go test ./...`, `go vet ./...`, Windows AMD64 compilation.
- Windows DVWA live test remains pending.

See `DVWA_V086_WINDOWS_TEST.md`.
