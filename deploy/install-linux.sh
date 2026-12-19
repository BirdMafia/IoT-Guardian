#!/usr/bin/env bash
# Install the hub as a service on Raspberry Pi OS, Debian or Ubuntu.
# Usage: sudo ./deploy/install-linux.sh   (run from the repository folder)
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Run with sudo." >&2; exit 1; fi
command -v python3 >/dev/null || { echo "python3 is required (3.12 or newer)." >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))' || { echo "Python 3.12 or newer is required." >&2; exit 1; }

id guardian >/dev/null 2>&1 || useradd --system --home-dir /var/lib/home-guardian --shell /usr/sbin/nologin guardian
install -d -o guardian -g guardian -m 700 /var/lib/home-guardian
python3 -m venv /opt/home-guardian/venv
/opt/home-guardian/venv/bin/pip install --quiet --upgrade "$(cd "$(dirname "$0")/.." && pwd)"
install -m 644 "$(dirname "$0")/home-guardian.service" /etc/systemd/system/home-guardian.service
systemctl daemon-reload
systemctl enable --now home-guardian

echo
echo "Hub installed and running. Next:"
echo "  1. Create your dashboard user:"
echo "     sudo -u guardian /opt/home-guardian/venv/bin/iot-guardian user YOURNAME --data /var/lib/home-guardian"
echo "  2. For your phone, put the dashboard behind Tailscale (see docs/setup.md):"
echo "     sudo tailscale serve --bg 8765"
