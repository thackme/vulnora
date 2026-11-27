# v0.99.19 — Benign upload policy controls

Runs three fixed, harmless text-file multipart requests to a dedicated loopback-only PHP fixture. Compares a strict filename/declared MIME/content policy with a content-only policy, validates the received digest and checks explicit removal of each temporary upload. No execution, persistent storage, unsafe file extensions or external targets. Fileinfo must be enabled to establish content-type evidence; otherwise the policy result is inconclusive. Reports preserve local fixture provenance, not vulnerability confirmation.

Start `php -S 127.0.0.1:8080 -t lab` and execute `./tools/Review-VulnoraUpload-v09919.ps1`. Run Go tests, vet and build. Aggregate `runtime-upload-v09919.json` alongside earlier runtime and upload reports. Windows execution pending. Real deployment storage authorization, execution handling and automatic session upload-progress cleanup are still unverified.
