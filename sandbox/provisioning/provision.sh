#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv
if apt-cache show yara >/dev/null 2>&1; then apt-get install -y yara || true; fi
if apt-cache show clamav >/dev/null 2>&1; then apt-get install -y clamav || true; fi
if id -u sentinel >/dev/null 2>&1; then
  usermod --shell /bin/bash sentinel
else
  useradd --create-home --shell /bin/bash sentinel
fi
install -d -o sentinel -g sentinel \
  /opt/sentinel/analysis_agent \
  /opt/sentinel/app/scanners \
  /opt/sentinel/app/core \
  /opt/sentinel/sandbox/rules \
  /opt/sentinel/inbox \
  /opt/sentinel/outbox \
  /mnt/evidence
cp /tmp/sentinel-agent.py /opt/sentinel/analysis_agent/agent.py
if [ -f /tmp/sentinel-dynamic.py ]; then cp /tmp/sentinel-dynamic.py /opt/sentinel/analysis_agent/dynamic.py; fi
if [ -d /tmp/sentinel-scanners ]; then cp -a /tmp/sentinel-scanners/. /opt/sentinel/app/scanners/; fi
cp /tmp/sentinel-redact.py /opt/sentinel/app/core/redact.py
cp /tmp/sentinel.yar /opt/sentinel/sandbox/rules/sentinel.yar
touch /opt/sentinel/app/__init__.py /opt/sentinel/app/core/__init__.py /opt/sentinel/app/scanners/__init__.py
cat >/opt/sentinel/mount-evidence.sh <<'MOUNT'
#!/bin/bash
mkdir -p /mnt/evidence
if mountpoint -q /mnt/evidence; then
  umount /mnt/evidence || true
fi
for _attempt in $(seq 1 30); do
  for dev in /dev/sr0 /dev/sr1 /dev/sr2; do
    if [ -b "$dev" ]; then
      if mount -o ro "$dev" /mnt/evidence && [ -f /mnt/evidence/evidence.bin ]; then
        exit 0
      fi
      umount /mnt/evidence 2>/dev/null || true
    fi
  done
  sleep 1
done
exit 0
MOUNT
chmod 755 /opt/sentinel/mount-evidence.sh
chown -R sentinel:sentinel /opt/sentinel
cat >/etc/systemd/system/sentinel-mount.service <<'UNIT'
[Unit]
Description=Mount SENTINEL evidence disc
Before=sentinel-analysis.service
[Service]
Type=oneshot
ExecStart=/opt/sentinel/mount-evidence.sh
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/sentinel-analysis.service <<'UNIT'
[Unit]
Description=SENTINEL offline analysis agent
After=sentinel-mount.service
Wants=sentinel-mount.service
[Service]
Type=oneshot
User=sentinel
WorkingDirectory=/opt/sentinel
Environment=PYTHONPATH=/opt/sentinel
ExecStart=/usr/bin/python3 /opt/sentinel/analysis_agent/agent.py
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable sentinel-mount.service sentinel-analysis.service
echo "Provisioning finished. Run scripts/prepare-sandbox.ps1 before any analysis. Do not leave NAT attached."
