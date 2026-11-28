#!/bin/bash
# ==============================================================================
# VEDETTA PRO - SYSTEMD SERVICE INSTALLER (LINUX & RASPBERRY PI)
# ==============================================================================
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="vedetta"
CURRENT_USER="$(id -un)"
PYTHON_BIN="$(which python3 || echo /usr/bin/python3)"

echo "🔧 Installing Vedetta SOC as a persistent systemd service..."

SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

sudo bash -c "cat <<EOF > $SERVICE_FILE
[Unit]
Description=Vedetta Pro Network Recon & Cyber Defense SOC
After=network.target

[Service]
Type=simple
User=$CURRENT_USER
WorkingDirectory=$DIR
ExecStart=$PYTHON_BIN $DIR/netscan.py web --port 7788
Restart=always
RestartSec=5
StandardOutput=append:$DIR/.netscan_data/vedetta.log
StandardError=append:$DIR/.netscan_data/vedetta.log

[Install]
WantedBy=multi-user.target
EOF"

sudo systemctl daemon-reload
sudo systemctl enable ${SERVICE_NAME}.service
sudo systemctl start ${SERVICE_NAME}.service

echo "✔ Vedetta service successfully installed and started!"
echo "👉 Status check: sudo systemctl status ${SERVICE_NAME}.service"
echo "👉 Stop service: sudo systemctl stop ${SERVICE_NAME}.service"
echo "👉 Web URL:      http://localhost:7788"
