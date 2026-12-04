#!/usr/bin/env bash
# NZBGet download queue -> one compact JSON line on stdout.
#
# The ONLY entry point into this plugin's network surface. Kept as scripts, not
# QML, so the whole thing can be run and diffed over SSH — the widget itself can
# only be checked by eye on the owner's screen.
#
#   backend.sh                    poll; print rate, queue and disk
#   backend.sh pause              pause downloading
#   backend.sh resume             resume downloading
#   backend.sh limit <kbps>       speed limit in KB/s, 0 = unlimited
#
#   {"ok":true,"bar_text":"↓ 12.4 MB/s","count":3,"items":[{...}]}
#   {"ok":false,"error":"not configured","items":[],"count":0}   and a non-zero exit
#
# Config: ~/.config/omarchy-nzbget/config.json
#   {"url":"https://nzbget.home.arpa:6791","user":"...","password":"..."}
set -uo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG="${OMARCHY_NZBGET_CONFIG:-$HOME/.config/omarchy-nzbget/config.json}"

if [ ! -e "$CFG" ] && [ ! -L "$CFG" ]; then
  printf '{"ok":false,"error":"not configured","items":[],"count":0,"truncated_count":0,"bar_text":""}\n'
  exit 1
fi
if [ ! -f "$CFG" ] || [ ! -r "$CFG" ]; then
  printf '{"ok":false,"error":"bad config","items":[],"count":0,"truncated_count":0,"bar_text":""}\n'
  exit 1
fi

# Credentials reach the helpers through the config path in the environment, never
# through argv, so they do not show up in `ps` for every other user on the box.
export OMARCHY_NZBGET_CONFIG="$CFG"

# Hard wall-clock cap above the Python deadline (12.5s) so a wedged worker is
# always terminated (SIGTERM first so Python emits a clean JSON error, SIGKILL
# 2s later if stuck).
run_py() {
  if command -v timeout >/dev/null 2>&1; then
    exec timeout --kill-after=2s 15 python3 -B "$@"
  fi
  exec python3 -B "$@"
}

if [ $# -eq 0 ]; then
  cmd="poll"
else
  cmd="$1"
fi

case "$cmd" in
  poll)
    [ $# -le 1 ] || { printf '{"ok":false,"error":"unknown command","items":[],"count":0,"truncated_count":0,"bar_text":""}\n'; exit 1; }
    run_py "$DIR/poll.py"
    ;;
  pause|resume)
    [ $# -eq 1 ] || { printf '{"ok":false,"error":"usage: %s"}\n' "$cmd"; exit 1; }
    run_py "$DIR/control.py" "$cmd"
    ;;
  limit)
    [ $# -eq 2 ] || { printf '{"ok":false,"error":"usage: limit <kbps>"}\n'; exit 1; }
    run_py "$DIR/control.py" limit "$2"
    ;;
  *)
    printf '{"ok":false,"error":"unknown command","items":[],"count":0,"truncated_count":0,"bar_text":""}\n'
    exit 1
    ;;
esac
