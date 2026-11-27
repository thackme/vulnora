# P389 R2 filename origin / allocation-class diagnostic

This probes PHP 8.3.36 session.c at the existing `zend_string_copy(session_started_filename)` assignment. It records producer-time flags **before** request heap teardown: original string is shared, interned flag, persistent allocator flag, reference count, ASan poisoned bit. No filename, pointer address, payload, or cookies are written. It reuses the no-session consumer transport.

**Install:** extract into Vulnora project root. This patch requires existing `r2-no-session-consumer.sh` and `vulnora-p389-php-8.3.36-r2reads:latest` image. Build:

```powershell
cd D:\EST_Test\EST_3\vulnora\lab\p389-r2-native-uaf
docker build -f .\Dockerfile.r2-origin -t vulnora-p389-php-8.3.36-r2origin:latest .
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Run-P389-R2-Origin.ps1
```

The runner creates `evidence/r2-filename-origin-8.3.36/r2-origin-result.json` and a copied `artifacts/sessions/native-filename-origin.log`, without changing past evidence. The script's `valid_run` still depends on a successful real three-request probe. **No `native_uaf_evidence` promotion** is done from flags alone.

- `interned=1` or `persistent=1`: current producer filename isn't straightforward request-heap owned; do not claim UAF from later cleanup.
- `interned=0 persistent=0`: request-lifetime *candidate* only. Does not establish exact free time or invalid access.
- `poisoned=1` at assignment: abnormal, investigate rather than infer exploitation.
- A memory report still requires stack attribution and a fixed-version negative control.

Source references: https://raw.githubusercontent.com/php/php-src/PHP-8.3.36/ext/session/session.c and `Zend/zend_string.h`; official advisory https://github.com/php/php-src/security/advisories/GHSA-g3vh-838c-65v7 .
