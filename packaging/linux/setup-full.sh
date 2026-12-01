#!/usr/bin/env bash
set -euo pipefail
if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run: sudo vulnora setup --full" >&2; exit 1
fi
if ! command -v apt-get >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1; then
  echo "Only APT and DNF Linux systems are supported" >&2; exit 1
fi
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y git golang-go nodejs npm python3 php-cli php-sqlite3 ca-certificates
else
  dnf install -y git golang nodejs npm python3 php-cli php-pdo ca-certificates
fi
for name in git go node npm npx python3 php; do
  command -v "$name" >/dev/null 2>&1 || { echo "Missing $name after dependency installation" >&2; exit 1; }
done
major="$(node -p "Number(process.versions.node.split('.')[0])")"
if [[ "$major" -lt 22 ]]; then
  echo "Node.js 22+ required for Playwright; your distro has Node.js $major. Install a supported Node.js package and retry." >&2
  exit 1
fi
home=/var/lib/vulnora/browser
browsers=/var/lib/vulnora/ms-playwright
install -d -m 0755 "$home" "$browsers"
install -m 0644 /opt/vulnora/package.json "$home/package.json"
npm install --prefix "$home" --no-audit --no-fund --package-lock=false
export PLAYWRIGHT_BROWSERS_PATH="$browsers"
"$home/node_modules/.bin/playwright" install-deps chromium
"$home/node_modules/.bin/playwright" install chromium
echo "Full dependencies installed. Run: vulnora doctor -full"
