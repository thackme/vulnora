# R3 approved inert upload policy laboratory

Copy `upload.php` to your local PHP lab folder, or host the `fixtures` directory using PHP's localhost-only development server. The fixture accepts two tiny fixed inert files without storing them; it is not an upload exploit or a general upload vulnerability detector.

Example approval file (save as UTF-8):
```json
{
  "action_url": "http://127.0.0.1:8080/r3lab/upload.php",
  "parameter": "file",
  "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED",
  "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED"
}
```

Run: `vulnora.exe scan -u http://127.0.0.1:8080/r3lab/upload.php -active -authorize-lab -scope path -r3-control-file r3-control.json -max-pages 4 -max-requests 30 -max-active-requests 12 -output p366-r3-positive.json`.

Exactly two active multipart requests are authorized. No file is stored/retrieved by the fixture. Classification `policy_controls_observed` **does not imply** an upload vulnerability or exploitability.
