#!/bin/bash
set -euo pipefail

# Single Portable Installer for Fortinet Firmware Vulnerability Report Pipeline
# Restores dependencies, folder permissions, credential vault directory, and cron jobs
# on this server or any new Ubuntu/Debian server after migration.
#
# Usage:
#   bash ./install.sh [--setup-creds]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VAULT_DIR="/etc/fortinet_firmware_cve"
CRON_FILE="/etc/cron.d/fortinet_firmware_cve_report"
SETUP_CREDS=false

for arg in "$@"; do
  case "$arg" in
    --setup-creds) SETUP_CREDS=true ;;
    *)
      echo "Usage: $0 [--setup-creds]" >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  if [ -n "${DISPLAY:-}" ] && [ -x /usr/bin/ssh-askpass ]; then
    export SUDO_ASKPASS=/usr/bin/ssh-askpass
    exec sudo -A -E bash "$0" "$@"
  else
    exec sudo -E bash "$0" "$@"
  fi
fi

TARGET_USER="${SUDO_USER:-$(stat -c '%U' "$SCRIPT_DIR")}"
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || stat -c '%G' "$SCRIPT_DIR")"

echo "=== [1/5] Installing system & Python dependencies ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  python3 python3-netmiko python3-cryptography python3-openpyxl \
  zenity ssh-askpass cron

if ! python3 -c "import sys; sys.path.insert(0, '$SCRIPT_DIR/.pydeps'); import netmiko, cryptography, openpyxl" >/dev/null 2>&1; then
  echo "Installing missing Python modules via pip3..."
  apt-get install -y -qq python3-pip || true
  python3 -m pip install --break-system-packages --quiet netmiko cryptography openpyxl
fi

echo "=== [2/5] Preparing directories & script permissions in $SCRIPT_DIR ==="
mkdir -p "$SCRIPT_DIR/out/status" "$SCRIPT_DIR/cache" "$SCRIPT_DIR/report" "$SCRIPT_DIR/logs"
chmod 0755 \
  "$SCRIPT_DIR/run_firmware_report.sh" \
  "$SCRIPT_DIR/fw_scan.py" \
  "$SCRIPT_DIR/generate_firmware_excel.py" \
  "$SCRIPT_DIR/cleanup_reports.py" \
  "$SCRIPT_DIR/setup_credentials.py" \
  "$SCRIPT_DIR/install.sh"

if [ ! -f "$SCRIPT_DIR/devices.csv" ]; then
  echo "WARNING: $SCRIPT_DIR/devices.csv not found. Copy devices.csv before running scans." >&2
fi

if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  chown -R "$TARGET_USER:$TARGET_GROUP" "$SCRIPT_DIR/out" "$SCRIPT_DIR/cache" "$SCRIPT_DIR/report" "$SCRIPT_DIR/logs"
fi

echo "=== [3/5] Preparing encrypted credential vault $VAULT_DIR ==="
mkdir -p "$VAULT_DIR"
chown root:root "$VAULT_DIR"
chmod 0700 "$VAULT_DIR"

if [ -f "$VAULT_DIR/credentials.enc" ] && [ -f "$VAULT_DIR/.vault.key" ]; then
  chown root:root "$VAULT_DIR/credentials.enc" "$VAULT_DIR/.vault.key"
  chmod 0600 "$VAULT_DIR/credentials.enc" "$VAULT_DIR/.vault.key"
  echo "Existing encrypted vault preserved at $VAULT_DIR."
else
  echo "NOTE: No credential vault found yet in $VAULT_DIR."
  if [ "$SETUP_CREDS" = true ]; then
    /usr/bin/python3 "$SCRIPT_DIR/setup_credentials.py" --slot 1
  fi
fi

echo "=== [4/5] Installing cron schedule at $CRON_FILE ==="
cat << EOF > "$CRON_FILE"
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# Cleanup Daily Excel reports every Sunday at 01:00 (keep Weekly/Monthly/Quarterly)
0 1 * * 0 root /usr/bin/python3 $SCRIPT_DIR/cleanup_reports.py --target daily >> $SCRIPT_DIR/logs/cleanup.log 2>&1

# Daily Fortinet Firmware Vulnerability Excel report at 02:45
45 2 * * * root $SCRIPT_DIR/run_firmware_report.sh daily >> $SCRIPT_DIR/logs/automation.log 2>&1

# Weekly Fortinet Firmware Vulnerability Excel report every Monday at 03:15
15 3 * * 1 root $SCRIPT_DIR/run_firmware_report.sh weekly >> $SCRIPT_DIR/logs/automation.log 2>&1

# Monthly Fortinet Firmware Vulnerability Excel report on the 1st of every month at 03:45
45 3 1 * * root $SCRIPT_DIR/run_firmware_report.sh monthly >> $SCRIPT_DIR/logs/automation.log 2>&1

# Quarterly Fortinet Firmware Vulnerability Excel report on Jan 1, Apr 1, Jul 1, Oct 1 at 04:15
15 4 1 1,4,7,10 * root $SCRIPT_DIR/run_firmware_report.sh quarterly >> $SCRIPT_DIR/logs/automation.log 2>&1

# Cleanup Weekly & Monthly Excel reports every 3 months (keep Quarterly) at 05:15
15 5 1 1,4,7,10 * root /usr/bin/python3 $SCRIPT_DIR/cleanup_reports.py --target weekly-monthly >> $SCRIPT_DIR/logs/cleanup.log 2>&1
EOF
chown root:root "$CRON_FILE"
chmod 0644 "$CRON_FILE"

if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now cron >/dev/null 2>&1 || true
fi

echo "=== [5/5] Self-verification ==="
python3 -c "import sys; sys.path.insert(0, '$SCRIPT_DIR/.pydeps'); import netmiko, cryptography, openpyxl"
bash -n "$SCRIPT_DIR/run_firmware_report.sh"
python3 -m py_compile \
  "$SCRIPT_DIR/fw_scan.py" \
  "$SCRIPT_DIR/fortios_lifecycle.py" \
  "$SCRIPT_DIR/generate_firmware_excel.py" \
  "$SCRIPT_DIR/cleanup_reports.py" \
  "$SCRIPT_DIR/setup_credentials.py"

echo "OK: Fortinet Firmware Vulnerability Report pipeline installed & verified."
echo "Next steps (if migrating to a fresh server):"
echo "  1. Setup Primary SSH credential  : SUDO_ASKPASS=/usr/bin/ssh-askpass sudo -A -E python3 $SCRIPT_DIR/setup_credentials.py --slot 1"
echo "  2. Setup Fallback SSH credential : SUDO_ASKPASS=/usr/bin/ssh-askpass sudo -A -E python3 $SCRIPT_DIR/setup_credentials.py --slot 2"
echo "  3. Run manual daily test         : SUDO_ASKPASS=/usr/bin/ssh-askpass sudo -A $SCRIPT_DIR/run_firmware_report.sh daily"
