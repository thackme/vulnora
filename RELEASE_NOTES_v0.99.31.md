# Vulnora v0.99.31 — Runtime and storage assessment

Two tracks: local PHP policy inventory (memory, request limits, upload progress and CGI configuration) and synthetic storage isolation / directory boundary controls. No additional remote probes, executable uploads, resource exhaustion, or runtime corruption tests are introduced.

Run on Windows from the project root:

```powershell
go run ./tools/releasecheck
$env:Path += ';C:\php'
cmd /c "php tools\runtime-storage-review.php > runtime-storage-v09931.json"
Get-Content runtime-storage-v09931.json
go build -o vulnora.exe ./cmd/vulnora
.\vulnora.exe evidence-report -inputs "runtime-v09917.json,runtime-local-v09917.json,runtime-multipart-v09918.json,runtime-upload-v09919-retest.json,runtime-path-v09920.json,runtime-storage-v09931.json" -output evidence-runtime-storage-v09931.json -markdown evidence-runtime-storage-v09931.md -html evidence-runtime-storage-v09931.html
```

On Linux, run `go run ./tools/releasecheck` and `php tools/runtime-storage-review.php > runtime-storage-v09931.json` on an operator-owned PHP CLI installation. Check the three fixture rows are `observed`; policy values may legitimately be `not_assessed`.

## Deployment review gates

| Area | Evidence to review in an authorized deployment | Acceptance boundary |
|---|---|---|
| Runtime memory and request reuse | Effective web SAPI, vendor patch record, worker lifecycle configuration and vendor diagnostic results | CLI inventory is not proof of memory safety or stale-state behavior. |
| Multipart and session progress | Actual web configuration, benign request lifecycle and cleanup evidence | Do not equate policy disclosure with verified cleanup. |
| CGI | Effective handler configuration, deployment documentation and vendor patch evidence | CGI behavior remains unassessed if deployment evidence is absent. |
| Upload | Actual storage location, aliases, server-side content validation and non-executing handler policy | Synthetic separation does not establish real handler behavior. |
| Traversal | Reviewed application path-resolution policy and controlled file-boundary evidence | Synthetic boundary is not a remote vulnerability finding. |

Keep original evidence and explicitly record absent or inconclusive controls. No automatic promotion to confirmed or negative findings. Mentor scope acceptance remains pending. Native execution of this update must be verified by the operator.
