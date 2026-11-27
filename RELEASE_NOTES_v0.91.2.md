# Vulnora v0.91.2: Session Verification Diagnostics

- Preserves the existing Go + YAML/JSON workflow architecture and PHP advisory assessment capabilities.
- Adds metadata-only `session_verification` diagnostic details to the JSON report **only when session verification fails**. This includes status codes, marker-presence booleans, final-path checks, and coarse error kinds; no response bodies, cookie contents, or marker values are stored.
- Supports an in-scope anonymous login-page redirect as a valid negative control, provided the anonymous final page is fetched successfully and lacks the verification marker.
- Requires the authenticated response to return successfully from the exact verification path with the authenticated-only marker.
- Fails closed if the anonymous control request fails or cannot be read.
- Go tests, go vet, and Windows amd64 cross-build passed. This release has not been tested against the user's live VM.

To diagnose a still-failing scan:
`$r = Get-Content .\mutillidae-advisories-v0912.json -Raw | ConvertFrom-Json; $r.session_verification | Format-List *`
