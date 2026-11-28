#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PHP_BIN=${1:-php}
if [ ! -x "$ROOT/vulnora" ]; then sh "$ROOT/build.sh"; fi
cd "$ROOT"
mkdir -p demo-results/python
echo "Running disposable PHP lab positive and negative controls..."
python3 lab/vulnora-validation/verify_lab.py --php "$PHP_BIN" --output demo-results/python/fixture-controls.json
echo "Running scanner against disposable PHP lab..."
python3 lab/vulnora-validation/scan_lab.py --php "$PHP_BIN" --vulnora "$ROOT/vulnora" --output-dir demo-results/python --max-requests 240 --max-active-requests 80
echo "Running report comparison unit tests..."
python3 -m unittest discover -s lab/vulnora-validation -p test_compare_reports.py -v
echo "All Python verification commands completed successfully."
