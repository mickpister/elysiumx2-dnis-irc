#!/bin/sh
set -eu
# pipefail became POSIX in 2024; keep it enabled wherever the shell supports it.
if (set -o pipefail) 2>/dev/null; then
  set -o pipefail
fi
LABEL="${1:-elysium-hub}"
DATA_DIR="${2:-$HOME/.elysiumx2-dnis-irc-container/$LABEL/busybox-root}"
if [ -f "$DATA_DIR/daemon.pid" ]; then
  PID="$(cat "$DATA_DIR/daemon.pid" 2>/dev/null || true)"
  [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
  rm -f "$DATA_DIR/daemon.pid"
fi
rm -f "$HOME/.config/systemd/user/elysiumx2-dnis-irc-$LABEL.service"
rm -f "$HOME/Library/LaunchAgents/io.elysiumx2.dnis-irc.$LABEL.plist"
rm -f "$HOME/.termux/boot/elysiumx2-dnis-irc-$LABEL.sh"
if [ -n "${PREFIX:-}" ]; then rm -rf "$PREFIX/var/service/elysiumx2-dnis-irc-$LABEL"; fi
echo "[irc-uninstall] Stopped IRC daemon and removed auto-start hooks for '$LABEL'. Keys/data preserved in $DATA_DIR."
