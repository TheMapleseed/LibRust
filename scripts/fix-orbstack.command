#!/bin/zsh
set -euo pipefail
# Clear rotated OrbStack logs that block vmgr startup under TCC.
rm -f "$HOME/.orbstack/log/vmgr.1.log" "$HOME/.orbstack/log/vmgr.2.log" || true
: > "$HOME/.orbstack/log/vmgr.1.log" 2>/dev/null || true
: > "$HOME/.orbstack/log/vmgr.2.log" 2>/dev/null || true
open -a OrbStack || /Applications/OrbStack.app/Contents/MacOS/OrbStack &
for i in {1..60}; do
  if docker info >/dev/null 2>&1; then
    echo READY
    docker info 2>&1 | head -8
    exit 0
  fi
  sleep 2
done
echo FAILED
orbctl status || true
exit 1
