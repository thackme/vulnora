# Vulnora v0.87.1: Offline Evidence Reporting Corrections

- Deduplicate repeated **potential** findings on the same endpoint/category/parameter/security level while retaining `source_files` and `evidence_count` as audit trails. The underlying source reports remain unchanged.
- Recognize explicit `parameter_assessments[].outcome=not_observed` (notably DVWA FI High) as a scoped negative control. Authentication/security setting remain unverified when the source says `cookie-supplied-unverified`.
- Record secure fixture non-demonstrations for the three known bundled negative-control reports; fixture naming is not a general guarantee of security.
- Add bounded `exploitability` descriptions **only** for explicitly recognized verifier IDs with known source-described effects. No broader claims are inferred.
- Preserve manual XSS operator attestations as a separate class; never count them as automated findings.
- JSON schema version incremented to 2. CLI remains `evidence-report`; existing scanner and assessment workflows are unchanged.
- 12 source entries stay separate. The user's historical 12 potential entries should become 2 distinct potential findings with evidence_count 6 each. Six confirmed findings remain six, and negative controls include FI High and named secure fixtures.
