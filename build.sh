#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
command -v go >/dev/null 2>&1 || { echo 'Go is required' >&2; exit 1; }
CGO_ENABLED=0 go build -o vulnora ./cmd/vulnora
printf 'Built ./vulnora\n'
