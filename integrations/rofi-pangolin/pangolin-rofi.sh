#!/usr/bin/env bash
# Pillar 10 (#195): Rofi / Wofi launcher integration for Pangolin CLI on Linux
set -euo pipefail

LAUNCHER="${PANGOLIN_LAUNCHER:-rofi -dmenu -i -p Pangolin}"
ITEMS="$(pangolin item list --json | jq -r '.[].title')"
CHOICE="$(printf '%s\n' "$ITEMS" | $LAUNCHER)"
[ -z "$CHOICE" ] && exit 0

SECRET="$(pangolin item get "$CHOICE" --field password)"
if command -v wl-copy >/dev/null 2>&1; then
  printf '%s' "$SECRET" | wl-copy
elif command -v xclip >/dev/null 2>&1; then
  printf '%s' "$SECRET" | xclip -selection clipboard
fi
