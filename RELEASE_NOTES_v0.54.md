# Vulnora v0.54: Portable approved POST form actions

## Scope
This release adds deterministic, explicitly selected POST form-action resolution and a new benign PHP regression fixture. It does not add generalized authenticated assessment, CSRF token refresh or automatic vulnerability identification.

## Features
- New reusable Go operation `http.form_action`: given a bounded HTML GET response and an explicitly approved action (`value`), resolve the unique POST form's relative or absolute same-origin action to a URL suitable for `http.request.input`. No HTTP request is sent by resolution.
- Fail closed for missing, ambiguous or out-of-origin POST forms, unsupported encoding, query-bearing approved actions, malformed pages and oversized inputs.
- `http.form_extract` also rejects unsupported POST form encodings.
- New `examples/portable-post-session/portable-post.yaml`: 10 operations; form extraction and form action derived from one session-scoped GET; controlled baseline, harmless marker and invalid CSRF POSTs; result is an observation only.
- New `lab/verification/portable-post/` fixture: multiple separate POST forms, an explicitly approved relative submit action and per-GET CSRF token issuance.
- Unit tests for multi-form handling, missing form, external action, ambiguous action, unsupported encoding and existing regression suite.

## Windows validation
With the `lab` directory available, run:

```powershell
php -S 127.0.0.1:8080 -t lab
```

In another terminal:

```powershell
.\vulnora.exe plan -workflows examples/portable-post-session
.\vulnora.exe scan -u http://127.0.0.1:8080/verification/ -scope path -workflows examples/portable-post-session -workflow-ids approved-portable-post-observation -active -auto-probes=false -output portable-post-report.json
```

Expect 1 workflow, 3 active POST requests, 1 observation and 0 vulnerability findings. The observations' `evidence_records` should include `http.form_action`. The workflow intentionally posts only to the bundled non-mutating fixture.

## Verified in development
- `go test ./...` and `go vet ./...` pass.
- Windows amd64 cross-build completes.
- Local PHP 8.4 integration returns one observation with no scan errors.
- Source and Windows archives passed integrity tests.

## Known limitations
- HTML extraction is intentionally restricted to quoted HTML attributes and simple `<input>` controls; `select`, `textarea`, client-rendered forms, duplicated controls and multipart submissions are unsupported.
- The scanner does not automatically refresh expired tokens during a workflow. A fresh GET on each new run obtains current form state, but mid-run expiration is not handled.
- Binding to independently developed PHP applications still requires specific approved workflow configuration and independent validation.
- Approved POST workflows can have side effects on arbitrary applications. This demonstration must be used only with the non-mutating fixture under explicit authorization.
- LLM workflow generation remains deferred until the Go engine passes external compatibility criteria.
