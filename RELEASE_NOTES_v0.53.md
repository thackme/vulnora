# Vulnora v0.53: Controlled session-bound POST verification

This release builds on v0.52's POST form discovery. Note: Vulnora already contained the `http.request` POST operation, isolated `workflow_session` cookie jars, `http.form_extract`, and `http.form_field_replace`. v0.53 integrates and tests those primitives in a bounded, non-mutating PHP fixture and adds a new three-control verification operation.

## Changes

- New `response.post_session_policy` operation, registered for JSON/YAML workflows, validates positive baseline, harmless probe, and explicit negative token control. It does not return or serialize CSRF secrets.
- New approved `examples/approved-post-session/session-post.yaml` workflow with 9 ordered steps, isolated `workflow_session` cookie handling, HTML form extraction, form field replacement, three explicitly authorized POSTs, reflection comparison and negative token control.
- New `lab/verification/post/index.php` PHP fixture that issues a session-associated hidden CSRF token. POST only accepts fixed harmless test markers. It is stateless with respect to business data and returns 403 for invalid CSRF tokens.
- Focused positive and negative Go tests for the new operation and regression coverage across existing modules.

## Windows test

Run the local PHP server:

```powershell
php -S 127.0.0.1:8080 -t lab
```

Offline validate:

```powershell
.\vulnora.exe plan -workflows examples/approved-post-session
```

Run the explicitly approved local fixture test:

```powershell
.\vulnora.exe scan `
  -u http://127.0.0.1:8080/verification/ `
  -scope path -workflows examples/approved-post-session `
  -workflow-ids approved-session-post-observation `
  -active -auto-probes=false `
  -output post-session-report.json
```

Expected: completed, one observed workflow, zero confirmed vulnerability findings, and three POST active probe attempts. The result demonstrates an approved, local, non-mutating, CSRF-protected POST flow; it does not prove any security issue or real-world POST applicability.

## Limitations and safety

- The fixture accepts known harmless values only and uses a unique, server-issued session token; no credentials are needed.
- POST execution still requires `-active`, remains subject to request budgets, target scope and risk-action safeguards. This workflow is for explicitly approved localhost fixture use only.
- No automatic POST submissions are added to discovery or preflight.
- HTML extraction continues to support only a conservative subset of input types; JavaScript-generated forms, arbitrary CSRF schemes, full login automation and general production form applicability are not implemented.
- POST token rejection is a useful observation, not proof that the application is universally protected against CSRF.
- LLM integration remains deferred until independent real-world PHP compatibility is demonstrated.
