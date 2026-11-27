# Vulnora v0.26: Canonical GET targets and explicitly approved POST checks

## Improvements
- Discovered GET parameters are normalized by scheme, host, path, and parameter **before** running controlled probes. The representative URL retains existing query values where available.
- One GET assessment per unique target and parameter, rather than probing the same field from both a URL and GET form.
- The new `response.post_reflection_new` operation checks a benign POST marker against a baseline. It only supports diagnostic observations, not XSS confirmation.
- The validator requires the POST reflection marker to occur in an explicit preceding POST request body in the same workflow.
- `examples/approved-post/echo.yaml` explicitly targets the bundled `echo.php` lab fixture; arbitrary discovered POST forms are never submitted.
- POST requests require `-active`, and request scope and existing safety checks remain enforced.

## Windows tests
Start the lab: `php -S 127.0.0.1:8080 -t lab`.

Canonical GET discovery:
```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active -workflows examples/dynamic-parameters `
  -output dynamic-report.json
```
Expected with the bundled fixture: **one active GET probe**, one `search` parameter assessment and one reflection observation. The discovered POST `message` field remains skipped.

Explicit approved POST:
```powershell
.\vulnora.exe scan -u http://127.0.0.1:8080/ `
  -scope path -active -workflows examples/approved-post `
  -output approved-post.json
```
Expected: two benign POST requests (baseline and probe) to `/echo.php` and one diagnostic reflection observation.

**Do not point POST examples at real applications without written permission and an endpoint-specific review.** A reflection observation does not establish XSS.

## Limitations
- v0.26 does not auto-submit arbitrary POST forms or preserve every original form input value. It supports explicitly described, approved POST bodies through the existing `http.request` operation.
- No browser rendering or XSS exploitability verification is included.
- The scanner's global active probe budget applies.
