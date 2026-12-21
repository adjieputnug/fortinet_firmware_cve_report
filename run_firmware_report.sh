#!/bin/bash
set -euo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="$BASE_DIR/out"
CACHE_DIR="$BASE_DIR/cache"
REPORT_DIR="$BASE_DIR/report"
LOG_DIR="$BASE_DIR/logs"
DEVICES_CSV="$BASE_DIR/devices.csv"
CRED_FILE="/etc/fortinet_firmware_cve/credentials.enc"
KEY_FILE="/etc/fortinet_firmware_cve/.vault.key"

mkdir -p "$OUT_DIR" "$CACHE_DIR" "$REPORT_DIR" "$LOG_DIR"

MODE="${1:-}"
TS="$(date '+%Y-%m-%d %H:%M:%S')"
echo "[$TS] Starting Fortinet Firmware Vulnerability Report task: $MODE"

case "$MODE" in
  daily)
    /usr/bin/python3 "$BASE_DIR/fw_scan.py" \
      -i "$DEVICES_CSV" \
      -o "$OUT_DIR" \
      --workers 8 \
      --cred-file "$CRED_FILE" \
      --key-file "$KEY_FILE"
    /usr/bin/python3 "$BASE_DIR/generate_firmware_excel.py" \
      --period daily \
      --out-dir "$OUT_DIR" \
      --cache-dir "$CACHE_DIR" \
      --report-root "$REPORT_DIR"
    ;;
  daily-report|weekly|monthly|quarterly)
    PERIOD="${MODE%-report}"
    /usr/bin/python3 "$BASE_DIR/generate_firmware_excel.py" \
      --period "$PERIOD" \
      --out-dir "$OUT_DIR" \
      --cache-dir "$CACHE_DIR" \
      --report-root "$REPORT_DIR"
    ;;
  *)
    echo "Usage: $0 {daily|daily-report|weekly|monthly|quarterly}" >&2
    exit 2
    ;;
esac

if [ "$(id -u)" -eq 0 ]; then
  OWNER_USER="${SUDO_USER:-$(stat -c '%U' "$BASE_DIR")}"
  OWNER_GROUP="$(id -gn "$OWNER_USER" 2>/dev/null || stat -c '%G' "$BASE_DIR")"
  if [ -n "$OWNER_USER" ] && [ "$OWNER_USER" != "root" ]; then
    chown -R "$OWNER_USER:$OWNER_GROUP" "$OUT_DIR" "$REPORT_DIR" "$CACHE_DIR" "$LOG_DIR"
  fi
fi

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Completed Fortinet Firmware Vulnerability Report task: $MODE"
