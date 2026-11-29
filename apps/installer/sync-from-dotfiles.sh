#!/usr/bin/env sh
# Copy the canonical bootstrap script from the dotfiles repo into this package.
# Source of truth for editing remains ~/dotfiles/install/bootstrap.sh until fully moved.
#
#   DOTFILES_DIR=~/dotfiles apps/installer/sync-from-dotfiles.sh
#
set -eu
ROOT=$(CDPATH= cd -P -- "$(dirname "$0")" && pwd)
SRC=${DOTFILES_DIR:-$HOME/dotfiles}/install/bootstrap.sh
DST="$ROOT/bootstrap.sh"

[ -r "$SRC" ] || { echo "error: cannot read $SRC" >&2; exit 1; }
sh -n "$SRC" || { echo "error: syntax error in $SRC" >&2; exit 1; }
cp -f "$SRC" "$DST"
sha256sum "$DST" | awk '{print "synced bootstrap.sh sha256", $1}'