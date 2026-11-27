# P389 M5/P08 scoped repair

Apply the three files under `internal/assessment/` to the Vulnora project, preserving paths.

## Changes
- Bounded-effect-confirmed rows no longer request *the same effect evidence again*. They explicitly request separate broader exploitability proof, preserving `not_established` status.
- Conditional CVSS scenario ratings request reviewer confirmation of assumptions and real-world impact. This is not a vulnerability score assigned from unverified deployment impact.
- Additional non-demonstration exploitability strings (`pending`, `failed`, `unconfirmed`, `review_required`, and variants) cannot be promoted to proven effects.

## Focused verification
`go test ./internal/assessment -count=1`

## Limits
Does not prove R2 native memory/CVE exploitability, refresh NVD independently, establish vendor-backport status, or provide mentor approval. Does not modify `release/v1-scope.json`.
