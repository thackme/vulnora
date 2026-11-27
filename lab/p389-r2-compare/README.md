# P389 R2 pinned PHP-FPM runtime comparison

Run in PowerShell from the Vulnora project root, with Docker Desktop running.

```powershell
# Extract this archive to lab/p389-r2-compare/; cd into it.
docker pull php:8.3.36-fpm-alpine
docker pull php:8.3.37-fpm-alpine
$old = (docker image inspect php:8.3.36-fpm-alpine --format '{{index .RepoDigests 0}}').Trim()
$new = (docker image inspect php:8.3.37-fpm-alpine --format '{{index .RepoDigests 0}}').Trim()
if (-not ($old -match '@sha256:[a-f0-9]{64}$') -or -not ($new -match '@sha256:[a-f0-9]{64}$')) { throw 'Could not resolve immutable image digests' }
@("PHP_AFFECTED_IMAGE=$old", "PHP_FIXED_IMAGE=$new") | Set-Content -Encoding ascii .env
docker compose config --quiet
docker compose up -d
# Verify runtime versions and working PHP-FPM endpoints:
curl.exe -sS http://127.0.0.1:18136/runtime.php
curl.exe -sS http://127.0.0.1:18137/runtime.php
# Controlled session tests (independent sessions):
curl.exe -sS http://127.0.0.1:18136/session.php
curl.exe -sS http://127.0.0.1:18137/session.php
# Positive and missing-field negative controls, on each image:
'VULNORA_P389_SAFE_MARKER' | Set-Content -NoNewline -Encoding ascii marker.txt
curl.exe -sS -F 'probe=@marker.txt;filename=marker.txt;type=text/plain' http://127.0.0.1:18136/multipart.php
curl.exe -sS -X POST http://127.0.0.1:18136/multipart.php
curl.exe -sS -F 'probe=@marker.txt;filename=marker.txt;type=text/plain' http://127.0.0.1:18137/multipart.php
curl.exe -sS -X POST http://127.0.0.1:18137/multipart.php
# Clean up after collecting evidence:
docker compose down
```

The images are pinned to local registry digests in `.env`; both versions use the same application and Nginx configurations. The external network is disabled for lab services, with only loopback host ports exposed. Do not run on public hosts or expose this vulnerable runtime. No native memory or use-after-free trigger is included; a 200 response or version match cannot prove CVE exploitation. Do not characterize the version comparison as completion of R2 native-memory proof.
