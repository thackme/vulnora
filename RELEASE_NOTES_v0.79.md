# Vulnora v0.79: Second Registered Operation

## New functionality

- Registered `response.header_observe` alongside `response.compare` in the deterministic Go operation dispatcher.
- Added offline `request-header-templates` command to rebind one reviewed single-input GET form from `response.compare` to `response.header_observe`. The resulting template is non-executable until separately approved.
- Reused runtime form identity validation, private-IP same-origin constraints, approval flags, disabled redirects and timeouts.
- Header observation sends one assessment GET, plus a separate read-only GET to revalidate the source form; no POST requests.
- Records the presence of a fixed set of response headers: `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Strict-Transport-Security`. HSTS is marked inapplicable over HTTP.
- Reports `header_observed`, `blocked` or `inconclusive`. Missing headers alone never confirm a vulnerability.
- Keeps the legacy `request-get-compare` CLI compatible.

## Windows lab validation procedure

From the extracted Vulnora directory, with your PHP lab running:

```powershell
.\vulnora.exe request-header-templates -templates .\templates-v073.json -form-id form_cd82afed6f63934c -output .\headers-templates-v079.json
.\vulnora.exe request-operation -templates .\headers-templates-v079.json -form-id form_cd82afed6f63934c -operation response.header_observe -baseline hello -authorize-lab -active -output .\headers-v079.json
Get-Content .\headers-v079.json
```

The header observation will only work if your live form still matches the reviewed contract. Expect `decision: header_observed`, `assessment_requests: 1`, and `header_observation.headers` with presence flags on successful HTTP 2xx responses. Do not infer vulnerability confirmation from header presence or absence.

The prior comparison operation still uses the original template:

```powershell
.\vulnora.exe request-operation -templates .\templates-v073.json -form-id form_cd82afed6f63934c -operation response.compare -baseline hello -changed world -authorize-lab -active -output .\compare-v079.json
```

## Scope and limitations

- This release supports read-only unauthenticated, private-literal-IP lab GET forms with one explicit assessment input.
- GET endpoints may have side effects in poorly designed applications; run only against explicitly authorized test endpoints.
- Authentication and session validation, POST tests, multi-input forms, broader cross-application compatibility and dynamic YAML/JSON workflow composition remain future work.
- Unit tests and Windows cross-compilation have passed. Windows PHP runtime validation is still required.
