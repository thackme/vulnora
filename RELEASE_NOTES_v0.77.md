# Vulnora v0.77: HTML reflection context observations

This release adds bounded, non-executable HTML reflection location analysis to the existing approved GET comparison path.

- Detects literal values within HTML text, quoted attributes, script and style content, comments, or ambiguous tag content.
- Counts observed HTML-escaped representations where the escaped value differs from the original.
- Limits classified matches to 32 (with `truncated` marker); does not include snippets, input values, or response bodies in reports.
- Analysis requires successful, stable-baseline HTML responses; otherwise `reflection.outcome` is `not_assessed`.
- No JavaScript/browser execution. Classification is lexical and can be ambiguous on malformed HTML. Reflection is not proof of XSS.
- Preserves prior strict lab authorization, GET-only execution, scope, and form checks.

## Windows validation

Use your existing v0.73-generated request templates with the same tested form:

```powershell
.\vulnora.exe request-get-compare -templates .\templates-v073.json -form-id form_cd82afed6f63934c -baseline hello -changed world -authorize-lab -active -output .\compare-v077.json
Get-Content .\compare-v077.json
```

Look at `reflection.outcome` and `reflection.contexts`. The application-specific context may vary.

## Limitations

This release is **not** a vulnerability verification engine. HTML context observations are not syntax-aware browser testing, and do not establish exploitability. Future work: generalized deterministic workflow operation execution, independent application validation, and vulnerability-specific verification contracts.
