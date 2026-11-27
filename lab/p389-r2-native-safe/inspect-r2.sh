#!/bin/sh
cd /opt/php || exit 1

timeout 25s php run-tests.php -q sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt > /tmp/regression.log 2>&1
rc=$?

tail -35 /tmp/regression.log

find sapi/fpm/tests -type f \( -name '*.diff' -o -name '*.out' -o -name '*.exp' \) |
while IFS= read -r f; do
    echo "=== $f ==="
    head -80 "$f"
done

exit "$rc"
