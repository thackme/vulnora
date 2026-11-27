# Vulnora v0.19: Identity Assurance and Verification Provenance

## Changes

- Added explicit `verification` block for confirmed authorization workflow findings: `scope`, `identity_assurance`, `production_identity_verified`, policy outcome, expected access, protected resource, role contexts, identity endpoints, and evidence step references.
- Added `identity_assurance: application_marker_only` to identity marker proof evidence. This field is set by Go, not by untrusted workflow definitions.
- Preserved the existing `status: confirmed` for compatibility. For marker-backed authorization checks, it means **the configured policy condition matched**, not that a real user's identity was independently validated.
- Reject `provides` capability grants for marker-backed authorization workflow findings.
- Existing 29 operation names, workflow filenames and CLI flags unchanged.
- Extended regression tests for assurance level, provenance, and rejection of unsupported capability grants.

## Limitations

- Identity markers are not cryptographic identity validation. Lab cookies are self-declared.
- Existing URL metadata may include parameters; review reports before distribution.
- No real-world authorization bypass should be reported as independently verified solely because `status` is `confirmed`.
