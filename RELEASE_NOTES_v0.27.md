# Vulnora v0.27: Active Assessment Controls and Reflection Context Evidence

## Changes

- `-auto-probes=false` disables built-in automatic GET reflection and FI probing while allowing explicitly defined YAML/JSON workflow requests, subject to the existing `-active` opt-in for POST requests and dynamically targeted GET workflows. The default remains `true` for backwards compatibility.
- New `response.reflection_context_observed` operation (38 total registered operations) compares a benign marker against a baseline and records a **lexical reflection-context hint**. It supports HTML (`html_text`, `html_attribute`, `html_tag`, `html_comment`, `script_element`, `style_element`, or `unknown`) and plain-text (`plain_text`) responses.
- The `examples/dynamic-parameters` and `examples/approved-post` workflows now record `reflection_context` under structured evidence records where the operation succeeds.
- Existing response and authentication operations, CLI flags, reporting fields, and dynamic GET deduplication remain compatible.

## Limitations and safety

Context detection is a conservative string/markup heuristic, **not a browser rendering engine or proof of XSS**. It reports the first literal marker occurrence and may not accurately reflect dynamically assembled, nested, malformed, or encoded HTML. The operation does not execute JavaScript.

Automatic discovery of POST forms still does not grant permission to submit them. POST requests require `-active` and an explicit workflow; `-auto-probes=false` does not override those restrictions. The bundled POST workflow targets only the harmless local echo endpoint and sends two known form-encoded values. Site-wide POST field preservation and form-state handling remain future work.

## Windows lab test

Start a PHP server in the Vulnora project folder:

```powershell
php -S 127.0.0.1:8080 -t lab
```

Then test the approved POST without unrelated automatic GET probes:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -active `
  -auto-probes=false `
  -workflows examples/approved-post `
  -output approved-post.json
```

Expected: 1 diagnostic POST observation and 2 active requests; the observation's evidence includes `reflection_context: plain_text`.

Test dynamic GET reflection:

```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path `
  -active `
  -workflows examples/dynamic-parameters `
  -output dynamic-report.json
```

Expected: 1 controlled reflection observation with `reflection_context: html_text`; a discovered POST form should still be skipped.

Run automated tests:

```powershell
go test ./...
go vet ./...
go build -o vulnora.exe ./cmd/vulnora
```

No GitHub changes have been made.
