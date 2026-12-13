#!/bin/sh
# Jalankan Homedroid MCP di latar belakang dan nyalakan ulang otomatis kalau mati.
cd "$(dirname "$0")" || exit 1
mkdir -p data
if [ -f data/server.pid ] && kill -0 "$(cat data/server.pid)" 2>/dev/null; then
  echo "Sudah jalan (pid $(cat data/server.pid))."
  exit 0
fi
(
  while true; do
    node server.js >> data/server.log 2>&1
    code=$?
    [ -f data/stop ] && break
    echo "$(date) server berhenti (kode $code), mulai ulang 5 detik lagi" >> data/server.log
    sleep 5
  done
) </dev/null >/dev/null 2>&1 &
echo $! > data/server.pid
rm -f data/stop
echo "Homedroid MCP dijalankan (pid $!). Log: data/server.log"
