#!/bin/sh
set -eu
DIR=""
SYSTEM=0
YES=0
while [ "$#" -gt 0 ]; do
 case "$1" in
  --install-dir) DIR="$2";shift 2;;
  --system) SYSTEM=1;shift;;
  --yes) YES=1;shift;;
  *) echo "Unknown argument $1" >&2;exit 2;;
 esac
done
if [ "$SYSTEM" -eq 1 ]; then
 [ "$(id -u)" -eq 0 ] || { echo "Run with sudo for system-wide uninstall" >&2; exit 1; }
 [ -n "$DIR" ] || DIR="/opt/vulnora"
 link="/usr/local/bin/vulnora"
else
 [ -n "$DIR" ] || DIR="${XDG_DATA_HOME:-$HOME/.local/share}/vulnora"
 link="$HOME/.local/bin/vulnora"
fi
case "$DIR" in
 ""|"/"|"$HOME"|"$HOME/"|"$HOME/.local" ) echo "Unsafe installation path" >&2;exit 1;;
esac
case "$DIR" in
 "/opt/vulnora") [ "$SYSTEM" -eq 1 ] || { echo "Use --system to uninstall /opt/vulnora" >&2; exit 1; };;
esac
[ -d "$DIR/source/.git" ] && [ -f "$DIR/vulnora" ] || { echo "Managed Vulnora installation not found" >&2;exit 1; }
if [ "$YES" -ne 1 ]; then
 printf "Remove managed Vulnora installation %s (user data outside it stays)? [y/N] " "$DIR"
 read -r reply
 case "$reply" in y|Y|yes|YES) ;; *) echo "Cancelled";exit 0;; esac
fi
if [ -L "$link" ] && [ "$(readlink "$link")" = "$DIR/vulnora" ]; then rm "$link";fi
rm -rf -- "$DIR"
echo "Vulnora uninstalled."
