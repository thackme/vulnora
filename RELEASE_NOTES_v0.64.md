# Vulnora v0.64: Declarative Authenticated Assessment Bridge

## New

- `auth-workflow -config FILE -plan` strictly validates a single authenticated SQL observation configuration, resolves supporting JSON rules relative to the workflow file, and sends **zero** network requests.
- `auth-workflow -config FILE -authorize-lab -active [-output FILE]` executes the approved assessment through the v0.62 authenticated Go assessment implementation. It authenticates from environment variables, verifies the login, selects and verifies DVWA Low using the authenticated security-settings form, uses a bounded list of registered SQL strategy templates, and performs semantic true/false comparison. A verified semantic differential remains **an observation**, not a confirmed vulnerability.
- Example configuration: `examples/authenticated-dvwa/sql-low-observation.json`. Includes exact authorized private IPv4 lab URLs, credential environment-variable references, configured SQL endpoint and parameter, reference/missing controls, and file references for semantic rule and strategy selection.
- Strict JSON schema (unknown fields rejected), BOM compatibility, bounded files, validated operation identity `verify.sql_semantic_controls`, and separate `-authorize-lab` / `-active` approvals.
- Exported output includes canonical endpoint and parameter, authentication and security verification, selected strategy and redacted evidence. No raw cookies, passwords, submitted values or response bodies are written.

## Critical architectural boundary

This is **not** yet end-to-end generic workflow step execution. The bridge checks that the semantic verifier is registered, but its HTTP, login, security-setting and SQL-control execution still delegates to `authdiscovery.Run`. The existing `verify.sql_semantic_controls` operation remains available to the normal workflow engine, but is not directly called by this bridge. A future release must expose authenticated transport/session and fixed SQL strategy construction as first-class Go operations and compose them in the standard step runner. Do not claim full LLM-ready authenticated workflow execution from this release.

## Windows test

Set `VULNORA_USERNAME` and `VULNORA_PASSWORD` environment variables locally; never paste a session ID or password into reports.

Offline validation:

`vulnora.exe auth-workflow -config examples/authenticated-dvwa/sql-low-observation.json -plan`

Approved isolated DVWA VM execution:

`vulnora.exe auth-workflow -config examples/authenticated-dvwa/sql-low-observation.json -authorize-lab -active -max-pages 15 -output dvwa-declarative-v064.json`

Expected from previously observed DVWA v0.62 conditions, *not guaranteed*: `auth=authenticated_verified`, `security=verified`, `SQL=semantic_differential_observed`, selected strategy `string_and`, eight SQL GET requests. An inconclusive result is valid if controls do not meet strict semantics.

## Tests

- `go test ./...` passed
- `go vet ./...` passed
- Cross-build Windows AMD64 executable passed
- Offline declarative example plan passed
- No DVWA connection is available in the build container; **actual Windows VM validation remains pending**.
