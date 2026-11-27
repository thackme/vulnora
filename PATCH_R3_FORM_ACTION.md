# v0.99.48 R3 Mutillidae 2.12.8 form-action compatibility hotfix

Apply after Patch 12 and its statistics hotfix. Replace only the two listed Go files.

Root cause: Mutillidae uses action="./index.php?page=upload-file.php", while the existing exact action allowlist omitted that relative spelling.

The fix adds that exact action only. Unknown actions remain rejected; the required filename file field and upload-file-php-submit-button submit field are unchanged. R3 still needs credential authentication, verified level 5 (or 2 if deployed), lab authorization, active mode, explicit upload approval, private scoped target, and at most 3 R3 HTTP requests.

Run: go test ./... -count=1; go vet ./...

Then retry the existing R3 authorized lab command. If no upload occurs, inspect the actual submit control from upload-file.php lines 175-215 and the R3 workflow outcome; do not loosen form checks blindly.
