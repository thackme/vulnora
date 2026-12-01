#!/bin/sh
set -eu
MODE=full
UPDATE=0
YES=0
INSTALL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/vulnora"
while [ "$#" -gt 0 ]; do
 case "$1" in
  --mode) MODE="$2"; shift 2;;
  --install-dir) INSTALL_DIR="$2"; shift 2;;
  --update) UPDATE=1; shift;;
  --yes) YES=1; shift;;
  *) echo "Unknown option: $1" >&2; exit 2;;
 esac
done
[ "$MODE" = full ] || { echo "Only full developer/test mode is implemented" >&2; exit 2; }
case "$INSTALL_DIR" in
 /*) ;;
 *) echo "Installation path must be absolute" >&2; exit 2;;
esac
case "$INSTALL_DIR" in
 "/"|"$HOME"|"$HOME/" ) echo "Unsafe installation root" >&2; exit 2;;
esac
case "$(uname -s)" in Linux) ;; *) echo "This installer supports Linux only" >&2; exit 2;; esac
REPO="https://github.com/thackme/vulnora.git"
SOURCE="$INSTALL_DIR/source"
STAGE="$INSTALL_DIR/.stage-$$"
BACKUP="$INSTALL_DIR/.backup-$$"
ASSETS="workflows intelligence checks rules profiles lab examples fixtures tools lab-tools"
has() { command -v "$1" >/dev/null 2>&1; }
install_pkg() {
 pkg="$1"
 if [ "$YES" -ne 1 ]; then
  printf "Install missing dependency %s using the system package manager? [y/N] " "$pkg"
  read -r answer
  case "$answer" in y|Y|yes|YES) ;; *) echo "Required dependency declined: $pkg" >&2; exit 1;; esac
 fi
 if has apt-get; then
  if [ "$(id -u)" -eq 0 ]; then apt-get update && apt-get install -y "$pkg"
  else sudo apt-get update && sudo apt-get install -y "$pkg"; fi
 elif has dnf; then
  if [ "$(id -u)" -eq 0 ]; then dnf install -y "$pkg"
  else sudo dnf install -y "$pkg"; fi
 else echo "Unsupported package manager. Install $pkg manually and rerun." >&2; exit 1; fi
}
ensure() {
 name="$1"; package="$2"
 if has "$name"; then echo "[OK] $name"; return; fi
 install_pkg "$package"
 has "$name" || { echo "$name not available after installation; check PATH" >&2; exit 1; }
}
ensure git git
ensure go golang-go
ensure node nodejs
ensure npm npm
ensure npx npm
ensure python3 python3
ensure php php-cli
if ! php -m | grep -iq '^pdo_sqlite$'; then
 echo "Missing PHP PDO SQLite extension used by the R6 lab"
 if has apt-get; then install_pkg php-sqlite3
 elif has dnf; then install_pkg php-pdo
 fi
 php -m | grep -iq '^pdo_sqlite$' || { echo "PHP CLI PDO SQLite extension unavailable; check php.ini" >&2; exit 1; }
fi
if ! go version | grep -Eq 'go1[.](2[3-9]|[3-9][0-9])'; then
 echo "System Go is older than 1.23; Go auto-toolchain will resolve the required compiler."
 export GOTOOLCHAIN=auto
fi
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
if [ "$NODE_MAJOR" -lt 22 ]; then
 echo "Node.js 22+ is required by the pinned Playwright version; trying the system package manager." >&2
 install_pkg nodejs
 NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
 [ "$NODE_MAJOR" -ge 22 ] || { echo "System package manager does not provide Node.js 22+. Install a trusted LTS 22/24/26 package and rerun." >&2; exit 1; }
fi
mkdir -p "$INSTALL_DIR"
if [ -d "$SOURCE/.git" ]; then
 origin=$(git -C "$SOURCE" remote get-url origin)
 case "$origin" in
  https://github.com/thackme/vulnora.git|git@github.com:thackme/vulnora.git|https://github.com/thackme/vulnora) ;;
  *) echo "Managed source has unexpected Git origin" >&2; exit 1;;
 esac
 [ -z "$(git -C "$SOURCE" status --porcelain)" ] || { echo "Uncommitted changes in managed source; refusing update" >&2; exit 1; }
 git -C "$SOURCE" switch main
 git -C "$SOURCE" pull --ff-only origin main
elif [ -e "$SOURCE" ]; then
 echo "Non-Git source path exists: $SOURCE" >&2; exit 1
else
 git clone --branch main --single-branch "$REPO" "$SOURCE"
fi
cd "$SOURCE"
npm install --no-audit --no-fund --package-lock=false
npx --no-install playwright install chromium
# Linux Chromium needs shared system libraries. Obtain approval for host changes.
if [ "$YES" -eq 0 ]; then
 printf "Install/verify Chromium shared system libraries using the package manager? [y/N] "
 read -r answer
 case "$answer" in y|Y|yes|YES) ;; *) echo "Full browser test installation requires approved Chromium libraries" >&2; exit 1;; esac
fi
npx --no-install playwright install-deps chromium
go test ./... -count=1
mkdir -p "$STAGE"
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
CGO_ENABLED=0 go build -o "$STAGE/vulnora" ./cmd/vulnora
for asset in $ASSETS; do
 [ -d "$asset" ] || { echo "Missing required asset: $asset" >&2; exit 1; }
 cp -R "$asset" "$STAGE/$asset"
done
COMMIT=$(git rev-parse HEAD)
printf '{"version":"dev","commit":"%s","branch":"main","mode":"full"}\n' "$COMMIT" > "$STAGE/manifest.json"
cp install.sh install.ps1 uninstall.sh uninstall.ps1 r7-outside-root-proof.txt "$STAGE/"
# Verify staged executable and data before changing the existing installation.
"$STAGE/vulnora" version
cd "$INSTALL_DIR"
mkdir -p "$BACKUP"
for asset in $ASSETS manifest.json install.sh install.ps1 uninstall.sh uninstall.ps1 r7-outside-root-proof.txt vulnora; do
 if [ -e "$asset" ]; then mv "$asset" "$BACKUP/$asset"; fi
 if [ -e "$STAGE/$asset" ]; then mv "$STAGE/$asset" "$asset"; fi
done
chmod 755 "$INSTALL_DIR/vulnora"
# The managed binary is the single canonical command. Do not overwrite unrelated executables.
mkdir -p "$HOME/.local/bin"
if [ -L "$HOME/.local/bin/vulnora" ] || [ ! -e "$HOME/.local/bin/vulnora" ]; then
 ln -sfn "$INSTALL_DIR/vulnora" "$HOME/.local/bin/vulnora"
else
 echo "Existing ~/.local/bin/vulnora is not a symlink; preserve it and use $INSTALL_DIR/vulnora" >&2
fi
if ! "$INSTALL_DIR/vulnora" doctor -full; then
 echo "Post-install verification failed; restoring previous installed runtime assets" >&2
 for asset in $ASSETS manifest.json install.sh install.ps1 vulnora; do
  rm -rf "$INSTALL_DIR/$asset"
  if [ -e "$BACKUP/$asset" ]; then mv "$BACKUP/$asset" "$INSTALL_DIR/$asset"; fi
 done
 exit 1
fi
rm -rf "$BACKUP"
echo "Installed Vulnora in $INSTALL_DIR. Add ~/.local/bin to PATH if necessary."
; then
 echo "Missing PHP PDO SQLite extension used by the bundled R6 verification fixture."
 if has apt-get; then install_pkg php-sqlite3
 elif has dnf; then install_pkg php-pdo
 fi
 php -m | grep -iq '^pdo_sqliteif ! go version | grep -Eq 'go1\.(2[3-9]|[3-9][0-9])'; then
 echo "System Go is older than 1.23; Go auto-toolchain will attempt a compatible toolchain during build."
 export GOTOOLCHAIN=auto
fi
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
if [ "$NODE_MAJOR" -lt 22 ]; then
 echo "Node.js 22+ is required by the pinned Playwright version; trying the system package manager." >&2
 install_pkg nodejs
 NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
 [ "$NODE_MAJOR" -ge 22 ] || { echo "System package manager does not provide Node.js 22+. Install a trusted LTS 22/24/26 package and rerun." >&2; exit 1; }
fi
mkdir -p "$INSTALL_DIR"
if [ -d "$SOURCE/.git" ]; then
 origin=$(git -C "$SOURCE" remote get-url origin)
 case "$origin" in
  https://github.com/thackme/vulnora.git|git@github.com:thackme/vulnora.git|https://github.com/thackme/vulnora) ;;
  *) echo "Managed source has unexpected Git origin" >&2; exit 1;;
 esac
 [ -z "$(git -C "$SOURCE" status --porcelain)" ] || { echo "Uncommitted changes in managed source; refusing update" >&2; exit 1; }
 git -C "$SOURCE" switch main
 git -C "$SOURCE" pull --ff-only origin main
elif [ -e "$SOURCE" ]; then
 echo "Non-Git source path exists: $SOURCE" >&2; exit 1
else
 git clone --branch main --single-branch "$REPO" "$SOURCE"
fi
cd "$SOURCE"
npm install --no-audit --no-fund --package-lock=false
npx --no-install playwright install chromium
# Linux Chromium needs shared system libraries. Obtain approval for host changes.
if [ "$YES" -eq 0 ]; then
 printf "Install/verify Chromium shared system libraries using the package manager? [y/N] "
 read -r answer
 case "$answer" in y|Y|yes|YES) ;; *) echo "Full browser test installation requires approved Chromium libraries" >&2; exit 1;; esac
fi
npx --no-install playwright install-deps chromium
go test ./... -count=1
mkdir -p "$STAGE"
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
CGO_ENABLED=0 go build -o "$STAGE/vulnora" ./cmd/vulnora
for asset in $ASSETS; do
 [ -d "$asset" ] || { echo "Missing required asset: $asset" >&2; exit 1; }
 cp -R "$asset" "$STAGE/$asset"
done
COMMIT=$(git rev-parse HEAD)
printf '{"version":"dev","commit":"%s","branch":"main","mode":"full"}\n' "$COMMIT" > "$STAGE/manifest.json"
cp install.sh install.ps1 uninstall.sh uninstall.ps1 r7-outside-root-proof.txt "$STAGE/"
# Verify staged executable and data before changing the existing installation.
"$STAGE/vulnora" version
cd "$INSTALL_DIR"
mkdir -p "$BACKUP"
for asset in $ASSETS manifest.json install.sh install.ps1 uninstall.sh uninstall.ps1 r7-outside-root-proof.txt vulnora; do
 if [ -e "$asset" ]; then mv "$asset" "$BACKUP/$asset"; fi
 if [ -e "$STAGE/$asset" ]; then mv "$STAGE/$asset" "$asset"; fi
done
chmod 755 "$INSTALL_DIR/vulnora"
# The managed binary is the single canonical command. Do not overwrite unrelated executables.
mkdir -p "$HOME/.local/bin"
if [ -L "$HOME/.local/bin/vulnora" ] || [ ! -e "$HOME/.local/bin/vulnora" ]; then
 ln -sfn "$INSTALL_DIR/vulnora" "$HOME/.local/bin/vulnora"
else
 echo "Existing ~/.local/bin/vulnora is not a symlink; preserve it and use $INSTALL_DIR/vulnora" >&2
fi
if ! "$INSTALL_DIR/vulnora" doctor -full; then
 echo "Post-install verification failed; restoring previous installed runtime assets" >&2
 for asset in $ASSETS manifest.json install.sh install.ps1 vulnora; do
  rm -rf "$INSTALL_DIR/$asset"
  if [ -e "$BACKUP/$asset" ]; then mv "$BACKUP/$asset" "$INSTALL_DIR/$asset"; fi
 done
 exit 1
fi
rm -rf "$BACKUP"
echo "Installed Vulnora in $INSTALL_DIR. Add ~/.local/bin to PATH if necessary."
 || { echo "Could not enable PHP PDO SQLite; check CLI php.ini" >&2; exit 1; }
fi
if ! go version | grep -Eq 'go1\.(2[3-9]|[3-9][0-9])'; then
 echo "System Go is older than 1.23; Go auto-toolchain will attempt a compatible toolchain during build."
 export GOTOOLCHAIN=auto
fi
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
if [ "$NODE_MAJOR" -lt 22 ]; then
 echo "Node.js 22+ is required by the pinned Playwright version; trying the system package manager." >&2
 install_pkg nodejs
 NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
 [ "$NODE_MAJOR" -ge 22 ] || { echo "System package manager does not provide Node.js 22+. Install a trusted LTS 22/24/26 package and rerun." >&2; exit 1; }
fi
mkdir -p "$INSTALL_DIR"
if [ -d "$SOURCE/.git" ]; then
 origin=$(git -C "$SOURCE" remote get-url origin)
 case "$origin" in
  https://github.com/thackme/vulnora.git|git@github.com:thackme/vulnora.git|https://github.com/thackme/vulnora) ;;
  *) echo "Managed source has unexpected Git origin" >&2; exit 1;;
 esac
 [ -z "$(git -C "$SOURCE" status --porcelain)" ] || { echo "Uncommitted changes in managed source; refusing update" >&2; exit 1; }
 git -C "$SOURCE" switch main
 git -C "$SOURCE" pull --ff-only origin main
elif [ -e "$SOURCE" ]; then
 echo "Non-Git source path exists: $SOURCE" >&2; exit 1
else
 git clone --branch main --single-branch "$REPO" "$SOURCE"
fi
cd "$SOURCE"
npm install --no-audit --no-fund --package-lock=false
npx --no-install playwright install chromium
# Linux Chromium needs shared system libraries. Obtain approval for host changes.
if [ "$YES" -eq 0 ]; then
 printf "Install/verify Chromium shared system libraries using the package manager? [y/N] "
 read -r answer
 case "$answer" in y|Y|yes|YES) ;; *) echo "Full browser test installation requires approved Chromium libraries" >&2; exit 1;; esac
fi
npx --no-install playwright install-deps chromium
go test ./... -count=1
mkdir -p "$STAGE"
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
CGO_ENABLED=0 go build -o "$STAGE/vulnora" ./cmd/vulnora
for asset in $ASSETS; do
 [ -d "$asset" ] || { echo "Missing required asset: $asset" >&2; exit 1; }
 cp -R "$asset" "$STAGE/$asset"
done
COMMIT=$(git rev-parse HEAD)
printf '{"version":"dev","commit":"%s","branch":"main","mode":"full"}\n' "$COMMIT" > "$STAGE/manifest.json"
cp install.sh install.ps1 uninstall.sh uninstall.ps1 r7-outside-root-proof.txt "$STAGE/"
# Verify staged executable and data before changing the existing installation.
"$STAGE/vulnora" version
cd "$INSTALL_DIR"
mkdir -p "$BACKUP"
for asset in $ASSETS manifest.json install.sh install.ps1 uninstall.sh uninstall.ps1 r7-outside-root-proof.txt vulnora; do
 if [ -e "$asset" ]; then mv "$asset" "$BACKUP/$asset"; fi
 if [ -e "$STAGE/$asset" ]; then mv "$STAGE/$asset" "$asset"; fi
done
chmod 755 "$INSTALL_DIR/vulnora"
# The managed binary is the single canonical command. Do not overwrite unrelated executables.
mkdir -p "$HOME/.local/bin"
if [ -L "$HOME/.local/bin/vulnora" ] || [ ! -e "$HOME/.local/bin/vulnora" ]; then
 ln -sfn "$INSTALL_DIR/vulnora" "$HOME/.local/bin/vulnora"
else
 echo "Existing ~/.local/bin/vulnora is not a symlink; preserve it and use $INSTALL_DIR/vulnora" >&2
fi
if ! "$INSTALL_DIR/vulnora" doctor -full; then
 echo "Post-install verification failed; restoring previous installed runtime assets" >&2
 for asset in $ASSETS manifest.json install.sh install.ps1 vulnora; do
  rm -rf "$INSTALL_DIR/$asset"
  if [ -e "$BACKUP/$asset" ]; then mv "$BACKUP/$asset" "$INSTALL_DIR/$asset"; fi
 done
 exit 1
fi
rm -rf "$BACKUP"
echo "Installed Vulnora in $INSTALL_DIR. Add ~/.local/bin to PATH if necessary."
