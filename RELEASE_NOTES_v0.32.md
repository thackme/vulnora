# Vulnora v0.32: Controlled PHP Loose Comparison Verification

- Added reusable `verify.php_loose_comparison` operation (43 operations total).
- Added vulnerable and strict-comparison PHP fixtures, each using a known non-secret lab reference.
- Added explicitly scoped three-response verification: denied control, exact reference, distinct 0e numeric-string probe.
- Requires matched protected marker and rejection marker; mismatched source URLs and duplicate parameters rejected.
- No real password guessing, credential disclosure, or authentication-bypass claim outside the controlled policy fixture.
- Workflows use read-only GETs and produce a confirmed finding only for the intentionally vulnerable fixture.
- Regression tests for secure denial and invalid proof metadata.

Validation on the bundled PHP lab: vulnerable fixture has one confirmed policy-relative finding, secure fixture none. Both use four workflow requests (seed + three probes), with three counted against the active request budget; passive mode skips the workflow.
