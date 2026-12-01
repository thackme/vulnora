#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
command -v php >/dev/null 2>&1 || { echo 'PHP CLI is required' >&2; exit 1; }
echo 'Starting intentionally vulnerable lab on http://127.0.0.1:8080/'
php -S 127.0.0.1:8080 -t lab
