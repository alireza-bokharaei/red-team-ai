# Running RedStrike on a server

Kali is a workstation. Most real engagements run from a small jump host or VPS — a host with
a stable IP, a firewall you control, and no desktop. This guide covers that deployment:
requirements, install, networking, hardening, backups, and the decisions you should make
before the first engagement.

## 1. What the server needs

| Item | Minimum | Comfortable |
|---|---|---|
| CPU | 2 vCPU | 4 vCPU (parallel swarm with `-w 4`) |
| RAM | 2 GB | 4 GB (dashboard + local model needs more) |
| Disk | 20 GB | 100 GB (evidence, report artefacts, backups) |
| OS | Debian 12 / Ubuntu 22.04 | same, minimal install |
| Python | 3.9 | 3.11+ |
| Network | outbound 443, inbound SSH | + 8443 if you use the validation channel |

No GUI, no Kali toolchain required. Every phase degrades gracefully when an external tool is
absent, so a bare server produces a slightly thinner but complete engagement.

If you also want a **local model**, add the RAM: a 14B quantised model wants ~10 GB and 4+
cores. That is the one component that does not fit a 2 GB host.

## 2. Installing

### systemd (recommended)

```bash
git clone <your-repo> /tmp/redstrike-src
cd /tmp/redstrike-src
sudo ./deploy/install-server.sh
```

Result:

```
/opt/redstrike/app         application (owned by redstrike)
/opt/redstrike/venv        isolated virtualenv
/opt/redstrike/etc         redstrike.yaml (mode 640)
/opt/redstrike/workspaces  engagement data
/opt/redstrike/backups     backup archives
/etc/systemd/system/redstrike-dashboard.service
```

The script is idempotent — re-running it upgrades the code and keeps your configuration.

Options:

| Flag | Effect |
|---|---|
| `--prefix DIR` | install somewhere else (default `/opt/redstrike`) |
| `--no-service` | skip the systemd unit |
| `--user NAME` | service account name (default `redstrike`) |

### Docker

```bash
docker build -f deploy/Dockerfile -t redstrike:2 .
docker compose -f deploy/docker-compose.yml up -d
```

### Without root

```bash
./deploy/install-server.sh --prefix ~/redstrike --no-service
~/redstrike/venv/bin/redstrike dashboard --workspace ~/redstrike/workspaces
```

## 3. Configuration before the first run

`/opt/redstrike/etc/redstrike.yaml`. The values that matter on a server:

```yaml
runtime:
  workspace: /opt/redstrike/workspaces
tor:
  enabled: false        # a server has a stable IP by design; enable per engagement if needed
dashboard:
  host: 127.0.0.1       # keep this; proxy it, do not expose it
  port: 8787
  token: ""             # set a long random value if anyone else can reach the port
c2:
  port: 8443
  tls: true
  allow_shell: false    # opt in per run, never globally
ai:
  enabled: false
  base_url: http://127.0.0.1:11434
```

Generate a dashboard token:

```bash
openssl rand -hex 24
```

## 4. Reaching the dashboard safely

The dashboard shows every finding, every piece of evidence and the full audit log. It is a
confidentiality boundary, so it stays on loopback and you reach it through something that
authenticates.

**SSH tunnel (no extra software):**

```bash
ssh -N -L 8787:127.0.0.1:8787 you@server
# then open http://localhost:8787 locally
```

**Caddy (automatic TLS, simple config):**

```
dashboard.example.com {
    basic_auth {
        ops $2a$14$...   # caddy hash-password
    }
    reverse_proxy 127.0.0.1:8787
}
```

**nginx:**

```nginx
server {
  listen 443 ssl http2;
  server_name dashboard.example.com;
  ssl_certificate     /etc/letsencrypt/live/dashboard.example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/dashboard.example.com/privkey.pem;

  location / {
    auth_basic "RedStrike";
    auth_basic_user_file /etc/nginx/redstrike.htpasswd;
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
  }
}
```

Never `--host 0.0.0.0` on a public interface without a token **and** a proxy in front. The
dashboard is read-only by design and cannot start a scan, but it can still leak a client's
entire assessment.

## 5. Firewall

```bash
# nftables / ufw equivalent
ufw default deny incoming
ufw allow 22/tcp                       # restrict to your admin range
# dashboard: no rule — reach it over SSH or the proxy
# validation listener (only during an authorised exercise)
ufw allow from <client-egress-range> to any port 8443 proto tcp
```

Close 8443 the moment the exercise window ends. The listener is TTL-bound, but a closed port
is a stronger guarantee than a timer.

## 6. Backups

```bash
# before the first engagement, and nightly by cron
/opt/redstrike/venv/bin/redstrike backup create -o /opt/redstrike/backups --full

# verify what you have
/opt/redstrike/venv/bin/redstrike backup verify /opt/redstrike/backups/redstrike-backup-*.tar.gz
```

Example cron entry (02:30 nightly, keep 14 days):

```cron
30 2 * * * /opt/redstrike/venv/bin/redstrike backup create -o /opt/redstrike/backups --full >> /var/log/redstrike-backup.log 2>&1
40 2 * * * find /opt/redstrike/backups -name 'redstrike-backup-*.tar.gz' -mtime +14 -delete
```

Copy archives off the host (object storage, an encrypted USB, a different region). A backup on
the same disk is a backup against nothing. Because credentials are redacted by default, a
leaked archive does not hand over your API keys — but it does contain client evidence, so
encrypt the destination anyway.

## 7. Restoring onto a new host

```bash
sudo ./deploy/install-server.sh --no-service          # rebuild the skeleton
sudo /opt/redstrike/venv/bin/redstrike backup restore \
     /tmp/redstrike-backup-host-20260201-023000.tar.gz --to /opt/redstrike
sudo /opt/redstrike/venv/bin/redstrike doctor
sudo systemctl start redstrike-dashboard
```

The restore keeps existing files and writes new ones beside them, so you can restore into a
live host without losing anything. Re-enter any redacted credential, then re-run `verify` on
the archive to confirm it travelled intact.

## 8. Operating it

```bash
systemctl status redstrike-dashboard
journalctl -u redstrike-dashboard -f

# an engagement, on the server, with everything logged
/opt/redstrike/venv/bin/redstrike run acme.com \
    --i-have-authorization --authorization-ref PO-2026-0142 \
    --workspace /opt/redstrike/workspaces -p standard --code /srv/client-repo
```

Engagement output lands in `/opt/redstrike/workspaces/<target>-<timestamp>/` and appears in
the dashboard within one refresh cycle.

## 9. Hardening checklist

- [ ] dashboard on `127.0.0.1` with a token, reachable only through a proxy or tunnel
- [ ] SSH key-only, root login disabled, fail2ban or equivalent
- [ ] `/opt/redstrike/etc/redstrike.yaml` mode 640, owned by the service account
- [ ] 8443 opened only for the exercise window
- [ ] nightly backup, verified weekly, copied off-host
- [ ] `redstrike doctor` in the weekly checklist
- [ ] scope and authorization reference set per engagement, never globally
