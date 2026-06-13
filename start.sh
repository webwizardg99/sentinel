#!/bin/bash
# SENTINEL — start all honeypot components
set -euo pipefail

SENTINEL_DIR="$(cd "$(dirname "$0")" && pwd)"
COWRIE_DIR="/home/wizardg/cowrie"
LOGS="$SENTINEL_DIR/logs"
mkdir -p "$LOGS"

echo "[SENTINEL] Starting stack..."

# ── Cowrie SSH Honeypot ──────────────────────────────────────────────────────
if ! pgrep -f "twistd.*cowrie\|cowrie.*twistd" >/dev/null 2>&1; then
  echo "[*] Starting Cowrie (SSH honeypot, port 2222)..."
  cd "$COWRIE_DIR"
  # Activate venv so twistd is in PATH
  source cowrie-env/bin/activate
  cowrie-env/bin/cowrie start 2>&1 | tee -a "$LOGS/cowrie_start.log"
  deactivate 2>/dev/null || true
  sleep 2
  if pgrep -f "twistd.*cowrie" >/dev/null 2>&1; then
    echo "    OK — Cowrie futtatva"
  else
    echo "    FIGYELEM: Cowrie nem indult el — ellenőrizd: $LOGS/cowrie_start.log"
  fi
else
  echo "[*] Cowrie already running"
fi

# ── HTTP Honeypot ────────────────────────────────────────────────────────────
if ! pgrep -f "http_honeypot.py" >/dev/null 2>&1; then
  echo "[*] Starting HTTP honeypot (port 8080)..."
  pip3 install aiohttp -q 2>/dev/null || true
  python3 "$SENTINEL_DIR/http_honeypot.py" >> "$LOGS/http.log" 2>&1 &
  echo "    PID: $!"
else
  echo "[*] HTTP honeypot already running"
fi

# ── Canary Server ─────────────────────────────────────────────────────────────
if ! pgrep -f "canary_server.py" >/dev/null 2>&1; then
  echo "[*] Starting Canary server (port 8181)..."
  python3 "$SENTINEL_DIR/canary_server.py" >> "$LOGS/canary.log" 2>&1 &
  echo "    PID: $!"
else
  echo "[*] Canary server already running"
fi

# ── Aggregator API ────────────────────────────────────────────────────────────
if ! pgrep -f "sentinel_aggregator.py" >/dev/null 2>&1; then
  echo "[*] Starting SENTINEL aggregator (port 8282)..."
  python3 "$SENTINEL_DIR/sentinel_aggregator.py" >> "$LOGS/aggregator.log" 2>&1 &
  echo "    PID: $!"
else
  echo "[*] Aggregator already running"
fi

echo ""
echo "[SENTINEL] Stack running:"
echo "  SSH honeypot  → port 2222  (Cowrie)"
echo "  HTTP honeypot → port 8080  (fake admin panels)"
echo "  Canary server → port 8181  (token triggers)"
echo "  Aggregator    → port 8282  (/api/sentinel)"
echo "  Logs          → $LOGS/"
