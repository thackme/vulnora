#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ ! -x "$ROOT/vulnora" ]; then sh "$ROOT/build.sh"; fi
cd "$ROOT"
mkdir -p demo-results
export VULNORA_R8_LIFECYCLE_APPROVED=YES
echo "Running exact loopback R8 session lifecycle fixture..."
exec "$ROOT/vulnora" scan \
  -u http://127.0.0.1:8080/r8-session-fixture.php \
  -scope path \
  -active -authorize-lab -auto-probes=false \
  -max-pages 4 -max-requests 50 -max-active-requests 20 \
  -timeout 10s \
  -output "$ROOT/demo-results/lab-r8-lifecycle.json"
