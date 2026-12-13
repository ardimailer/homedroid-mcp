#!/bin/sh
# Matikan Homedroid MCP.
cd "$(dirname "$0")" || exit 1
touch data/stop
if [ -f data/server.pid ]; then
  kill "$(cat data/server.pid)" 2>/dev/null
  rm -f data/server.pid
fi
pkill -f "node server.js" 2>/dev/null
echo "Homedroid MCP dimatikan."
