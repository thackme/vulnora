# Vulnora v0.45: Portable Approved Bindings and Parameter Coverage

- Adds optional `portable_sql` profile controls to the previously approved `mapped-approved-sql-boolean` GET workflow. Reference and absent records must be distinct bounded decimal IDs (1-8 digits), and response markers must be distinct bounded `VULNORA_` tokens. Boolean conditions remain fixed and read-only.
- Binds explicitly discovered parameter names and endpoint path suffixes without modifying the original workflow files.
- Permits an explicitly approved file-input parameter alias with a user-provided benign file canary and expected marker.
- Adds `profile.parameter_coverage` to JSON with individual method/URL/parameter/outcome records, including LFI assessment records.
- Preserves strict loopback profiles, explicit `-active`, the established request budget, existing profiles and evidence-backed vulnerability conclusions.
- Regression tests include approved `document`/`record` aliases, vulnerable and secure server controls, and rejection of unsafe SQL control strings. The original Go suite and static analysis pass.
- Integration verification of *new* alias bindings uses a local Go HTTP test server. Windows execution of actual PHP SQLite fixtures is not yet validated for v0.45.
