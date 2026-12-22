#!/bin/bash
# Läuft auf dem Mac-Runner vor dem Bau der App.
set -euo pipefail
python3 -m venv .venv && .venv/bin/pip -q install cryptography
swiftc -swift-version 5 App/RouterClient.swift pruefung/main.swift -o pruefer
for firmware in alt neu; do
  echo "== Firmware: $firmware"
  .venv/bin/python pruefung/router_attrappe.py $firmware 9443 > attrappe.log 2>&1 &
  attrappe=$!
  sleep 3
  ./pruefer
  wait "$attrappe" 2>/dev/null || true
  grep -q REBOOT attrappe.log
done
echo "Prüfung bestanden"
