#!/usr/bin/env bash
# Package-manager post-install hook. Never invoke apt/dnf recursively:
# they already hold the installation transaction lock.
set -u
if [[ "${1:-configure}" == "remove" ]]; then exit 0; fi
# CI validates package installation separately from the optional browser download.
# The default is unchanged for real installations; only an explicit test env
# may skip fetching Playwright and Chromium in a fresh smoke-test runner.
if [[ "${VULNORA_SKIP_BROWSER_SETUP:-0}" == "1" ]]; then
  echo "[Vulnora] CI smoke test: skipping Playwright/Chromium download."
  exit 0
fi
home=/var/lib/vulnora/browser
browsers=/var/lib/vulnora/ms-playwright
if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  echo "[Vulnora] Node/npm unavailable. Run vulnora doctor -full for repair guidance." >&2
  exit 0
fi
major="$(node -p "Number(process.versions.node.split('.')[0])" 2>/dev/null || echo 0)"
if [[ "$major" -lt 22 ]]; then
  echo "[Vulnora] Node.js 22+ is required for Playwright; detected $major." >&2
  echo "[Vulnora] Run vulnora doctor -full for repair guidance." >&2
  exit 0
fi
if [[ ! -r /opt/vulnora/package.json ]]; then
  echo "[Vulnora] package.json missing; run vulnora doctor -full." >&2
  exit 0
fi
mkdir -p "$home" "$browsers"
cp /opt/vulnora/package.json "$home/package.json"
# Pin Playwright from package.json; do not run npm as root with lifecycle scripts.
if ! npm install --prefix "$home" --ignore-scripts --no-audit --no-fund --package-lock=false; then
  echo "[Vulnora] Playwright download unavailable. Check network and run vulnora doctor -full." >&2
  exit 0
fi
export PLAYWRIGHT_BROWSERS_PATH="$browsers"
if ! "$home/node_modules/.bin/playwright" install chromium; then
  echo "[Vulnora] Chromium download unavailable. Check network and run vulnora doctor -full." >&2
fi
echo "[Vulnora] Package installed. Check full toolchain: vulnora doctor -full"
