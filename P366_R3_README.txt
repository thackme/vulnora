P366 R3 generic bounded upload-policy controls

Extract all files over your existing Vulnora source, preserving their paths.
Build: go build -o vulnora.exe ./cmd/vulnora

Host local PHP lab folder:
  cd D:\EST_Test\EST_3\vulnora\lab
  php -S 127.0.0.1:8080

Copy fixtures/r3-upload-bounded/upload.php into lab/r3lab/upload.php.
Configure r3-control.json in project root:
{
  "action_url": "http://127.0.0.1:8080/r3lab/upload.php",
  "parameter": "file",
  "accept_marker": "R3_TEXT_UPLOAD_ACCEPTED",
  "reject_marker": "R3_UNSUPPORTED_EXTENSION_REJECTED"
}

Scan:
  .\vulnora.exe scan -u http://127.0.0.1:8080/r3lab/upload.php -active -authorize-lab -scope path -r3-control-file .\r3-control.json -max-pages 4 -max-requests 30 -max-active-requests 12 -timeout 5s -output p366-r3-positive.json

Expected active requests: 2. Workflow: r3-generic-upload-policy-bounded. Outcome: policy_controls_observed. No vulnerability or exploitability conclusion. No files retained by example fixture.

Safety: local loopback HTTP only; exact approved discovered multipart POST form; fixed inert test contents and filenames; no redirects; finite 2-active-request budget; no code uploads; no file retrieval; no body or cookie exported to report.

Validation: focused tests, go test ./... -count=1, go vet ./..., and go build ./cmd/vulnora passed.
