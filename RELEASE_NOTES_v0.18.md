# Vulnora v0.18: Identity Evidence and Authorization Policy Verification

- Adds `verify.identity_marker`: application-specific marker must appear for a named context and not for an anonymous request to the same identity endpoint.
- Adds `verify.authorization_policy`: combines two distinct positive identity proofs with a policy violation candidate on the same protected resource.
- Verified evidence stores context names, step references, status codes and hashes, never cookie values or response bodies.
- Adds vulnerable and secure PHP fixtures and sample workflows at `examples/verified-authorization/`.
- Guardrails: `auth.*` confirmed findings must terminate with `verify.authorization_policy`; mere response difference cannot establish confirmation.

## Limitations

The local test fixture uses self-declared cookie roles. It demonstrates the engine's logic but is not a production-grade identity provider. For real application claims, trusted server-issued authenticated sessions, independent identities, known role policy, and application-specific proof criteria must be configured. A matching marker is not cryptographic proof of identity. The workflow's `confirmed` result means its supplied policy and evidence requirements matched, not that user identity was independently established outside the application.

## Validation performed

- `go test ./...`: all packages passed.
- Windows/amd64 binary cross-compiled successfully.
- Tested against a **fresh** localhost PHP fixture on a separate port: insecure protected endpoint produced one confirmed *lab-policy* finding; secure endpoint produced none.
- Actual application identity remains unverified by Vulnora, shown by `auth_status: named-contexts-supplied-unverified`.
