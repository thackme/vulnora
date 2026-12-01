#!/bin/sh
set -eu
DIR="${XDG_DATA_HOME:-$HOME/.local/share}/vulnora"
YES=0
while [ "$#" -gt 0 ]; do
 case "$1" in
  --install-dir) DIR="$2";shift 2;;
  --yes) YES=1;shift;;
  *) echo "Unknown argument $1" >&2;exit 2;;
 esac
done
case "$DIR" in
 ""|"/"|"$HOME"|"$HOME/"|"$HOME/.local" ) echo "Unsafe installation path" >&2;exit 1;;
esac
[ -d "$DIR/source/.git" ] && [ -f "$DIR/vulnora" ] || { echo "Managed Vulnora installation not found" >&2;exit 1; }
if [ "$YES" -ne 1 ]; then
 printf "Remove managed Vulnora installation %s (user data outside it stays)? [y/N] " "$DIR"
 read -r reply
 case "$reply" in y|Y|yes|YES) ;; *) echo "Cancelled";exit 0;; esac
fi
link="$HOME/.local/bin/vulnora"
if [ -L "$link" ] && [ "$(readlink "$link")" = "$DIR/vulnora" ]; then rm "$link";fi
rm -rf -- "$DIR"
echo "Vulnora uninstalled."
