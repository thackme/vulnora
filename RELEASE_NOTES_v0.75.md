# Vulnora v0.75: Repeatability and Response Observations

- Extends `request-get-compare` from two assessment GET requests to a bounded three-request sequence: baseline, changed, baseline repeat.
- Adds `baseline_stable` requiring matching response status and SHA-256 on the two baseline responses.
- Reports `inconclusive` when repeat baseline varies, rather than classifying a content difference as a reliable comparison.
- Adds `normalized_content_changed` for whitespace-normalized response comparison, and `baseline_input_reflected` / `changed_input_reflected` for literal substring observations. Neither reflection nor content changes prove XSS or other vulnerabilities.
- Preserves explicit `-authorize-lab -active`, exact form ID, source-page revalidation, private literal-IP same-origin rules, no redirect following, single-control GET only, and bounded 1 MiB response handling.
- POST, authentication, vulnerability confirmation, LLM workflow generation and more sophisticated volatile-token normalization are *not* implemented in this release.

## Windows validation

Run from the unpacked `vulnora` folder and reuse a fresh v0.73.1+ templates JSON:

```powershell
.\vulnora.exe request-get-compare -templates .\templates-v073.json -form-id form_cd82afed6f63934c -baseline hello -changed world -authorize-lab -active -output .\compare-v075.json
Get-Content .\compare-v075.json
```

The above form ID was observed on the earlier PHP lab; regenerate a template if it differs. Expect 3 assessment requests when all steps finish. Result must be validated on the actual Windows lab, not just in Go unit tests.
