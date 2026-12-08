# Hardened VPS Deployment Runbook

Deploy MiragePot on a throwaway VPS or isolated VM as a deception sensor.
This is the "company-grade" path: assume the host may be probed by
attackers and keep blast radius minimal.

## 1. Provision

- **Provider**: any cheap VPS (Hetzner CX22, DigitalOcean $6 droplet,
  Vultr, AWS Lightsail). Ubuntu 24.04 LTS.
- **Network**: public IP required — the point is to be found. Do **not**
  place it inside your corporate LAN/VPN.
- **Isolation**: no shared credentials with production; no mounts of
  sensitive data; no outbound calls except Ollama (localhost) and your
  SIEM endpoint.

## 2. Base hardening

```bash
# Dedicated unprivileged user for the honeypot
sudo useradd -m -s /bin/bash miragepot
sudo -iu miragepot

# Firewall: allow only SSH mgmt (your IP) + honeypot port
sudo ufw default deny incoming
sudo ufw allow from YOUR.IP.HERE to any port 22
sudo ufw allow 2222/tcp comment 'miragepot'
sudo ufw enable
```

- Keep **port 22 for your admin SSH only**; run MiragePot on 2222.
  Optionally move admin SSH to a non-standard port or key-only auth.
- Fail2ban on your admin port only.
- Disable password auth for your admin user; honeypot accepts anything
  by design.

## 3. Install

```bash
git clone https://github.com/evinbrijesh/MiragePot.git
cd MiragePot
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
# Ollama for realistic LLM responses
curl -fsSL https://ollama.com/install.sh | sh
ollama pull phi3
```

## 4. Configure for deception duty

```bash
cp .env.example .env
```

Minimum viable `.env`:

```ini
MIRAGEPOT_SSH_HOST=0.0.0.0
MIRAGEPOT_SSH_PORT=2222
MIRAGEPOT_LLM_MODEL=phi3
MIRAGEPOT_DASHBOARD_PASSWORD=<long random>
MIRAGEPOT_ENRICHMENT_ENABLED=true
MIRAGEPOT_SIEM_ENABLED=true
MIRAGEPOT_SIEM_HOST=<your-siem>
MIRAGEPOT_SIEM_FORMAT=cef
```

Optional reputation feed (abuse.ch Feodo or your own ipsum list):

```ini
MIRAGEPOT_REPUTATION_FEEDS=https://feodotracker.abuse.ch/downloads/ipblocklist.txt
```

## 5. Run as a service

```ini
# /etc/systemd/system/miragepot.service
[Unit]
Description=MiragePot AI honeypot
After=network.target ollama.service

[Service]
User=miragepot
WorkingDirectory=/home/miragepot/MiragePot
EnvironmentFile=/home/miragepot/MiragePot/.env
ExecStart=/home/miragepot/MiragePot/.venv/bin/python -m miragepot --dashboard
Restart=always
RestartSec=5
MemoryMax=2G
CPUQuota=150%
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/home/miragepot/MiragePot/data
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now miragepot
```

`MemoryMax`/`CPUQuota` cap resource abuse; `ProtectSystem=strict` +
`ReadWritePaths` confine writes to `data/`.

## 6. Log shipping

- **SIEM**: CEF/syslog handled by `MIRAGEPOT_SIEM_*` (see
  `SIEM_INTEGRATION.md`).
- **Off-box backup**: `scripts/backup.sh` tars `data/` — cron it hourly
  and ship to object storage:
  ```bash
  17 * * * * /home/miragepot/MiragePot/scripts/backup.sh /backups
  ```
- **Retention**: rotate `data/logs/` (logrotate, 30 days typical).

## 7. Dashboard access

Dashboard binds to `127.0.0.1:8501` by default. Reach it via SSH tunnel:

```bash
ssh -L 8501:localhost:8501 miragepot@<vps-ip>
# then open http://localhost:8501 in your browser
```

Never expose 8501 publicly — it contains attacker credentials in
plaintext. `MIRAGEPOT_DASHBOARD_PASSWORD` is mandatory.

## 8. Operational checklist

- [ ] `MIRAGEPOT_DASHBOARD_PASSWORD` set (dashboard refuses to start without it)
- [ ] Ollama bound to localhost only (default)
- [ ] ufw allows only 22 (admin) + 2222 (honeypot)
- [ ] SIEM receiving CEF events (`miragepot sessions export <id> -f cef` to verify)
- [ ] `scripts/backup.sh` cron'd
- [ ] Weekly: `miragepot actors list --save` + `miragepot ioc export -o event.json`
- [ ] Monthly: `scripts/evasion_test.py --baseline-host <real-ssh>` to check for new tells
