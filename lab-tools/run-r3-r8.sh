#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
for file in "$ROOT/lab/upload-vulnerable/received/vulnora-r3-allowed.txt" "$ROOT/lab/upload-vulnerable/received/vulnora-r3-exec.php"; do
  if [ -e "$file" ]; then
    echo "R3 preflight blocked: old lab upload proof exists: $file" >&2
    echo "Remove only the known disposable lab proof after confirming ownership; no files deleted." >&2
    exit 2
  fi
done
if [ ! -x "$ROOT/vulnora" ]; then
  sh "$ROOT/build.sh"
fi
cd "$ROOT"
mkdir -p demo-results
export VULNORA_R8_AUTHZ_APPROVED=YES
export VULNORA_R8_LIFECYCLE_APPROVED=YES
echo "Running approved loopback R3 upload and R8 authorization workflows..."
exec "$ROOT/vulnora" scan \
  -u http://127.0.0.1:8080/ \
  -scope path \
  -r3-control-file "$ROOT/lab-tools/r3-approval-8080.json" \
  -fi-canary r1-fi-canary.txt \
  -fi-marker VULNORA_R1_PAIRED_CANARY_2026_65 \
  -active -authorize-lab \
  -max-pages 60 -max-requests 240 -max-active-requests 80 \
  -timeout 10s \
  -output "$ROOT/demo-results/lab-r3-r8.json"
