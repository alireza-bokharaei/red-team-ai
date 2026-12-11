#!/usr/bin/env bash
# RedStrike server installer — Debian/Ubuntu (Kali included), systemd-based hosts.
#
#   sudo ./deploy/install-server.sh                 install for all users, service enabled
#   sudo ./deploy/install-server.sh --no-service    install only, no systemd unit
#   ./deploy/install-server.sh --prefix ~/redstrike per-user install, no root needed
#   sudo ./deploy/install-server.sh --with-tools    also install the optional Kali toolchain
#
# What it does, in order (nothing is hidden):
#   1. verifies python3 >= 3.9 and the system packages the optional extras need
#   2. creates a dedicated unprivileged service account (root installs only)
#   3. copies the application to $PREFIX/app and builds an isolated virtualenv
#   4. creates $PREFIX/etc (config) and $PREFIX/workspaces (engagement data)
#   5. installs a systemd unit that runs the dashboard and nothing else by default
#   6. verifies the install with `redstrike doctor`
#
# It never opens a firewall port, never enables Tor, and never runs an engagement.
set -euo pipefail

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="/opt/redstrike"
SERVICE=1
WITH_TOOLS=0
USER_NAME="redstrike"
PY="${PYTHON:-python3}"

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)      PREFIX="$2"; shift 2 ;;
    --no-service)  SERVICE=0; shift ;;
    --with-tools)  WITH_TOOLS=1; shift ;;
    --user)        USER_NAME="$2"; shift 2 ;;
    -h|--help)     sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || warn "not running as root: installing into $PREFIX as $(id -un)"
command -v "$PY" >/dev/null 2>&1 || fail "python3 not found"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
  || fail "Python 3.9+ required (found $("$PY" -V 2>&1))"

say "RedStrike server install → $PREFIX"

# ---- 1. system packages ---------------------------------------------------- #
if command -v apt-get >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
  say "checking system packages"
  MISSING=()
  for pkg in python3-venv python3-pip libpango-1.0-0 libcairo2 openssl; do
    dpkg -s "$pkg" >/dev/null 2>&1 || MISSING+=("$pkg")
  done
  if [ ${#MISSING[@]} -gt 0 ]; then
    say "installing: ${MISSING[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || warn "apt update failed, continuing"
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${MISSING[@]}" \
      || warn "some packages failed to install; PDF export or TLS may be unavailable"
  else
    say "all system packages already present"
  fi
fi

# ---- 2. service account ---------------------------------------------------- #
if [ "$(id -u)" -eq 0 ] && ! id "$USER_NAME" >/dev/null 2>&1; then
  say "creating service account '$USER_NAME'"
  useradd --system --home "$PREFIX" --shell /usr/sbin/nologin "$USER_NAME"
fi

# ---- 3. application + virtualenv ------------------------------------------- #
mkdir -p "$PREFIX"/{app,etc,workspaces,logs,backups}
say "copying application to $PREFIX/app"
if command -v rsync >/dev/null 2>&1; then
  rsync -a --delete \
    --exclude '.git' --exclude '.venv' --exclude '__pycache__' \
    --exclude '*.egg-info' --exclude 'engagements' \
    "$SOURCE_DIR"/ "$PREFIX/app"/
else
  tar -C "$SOURCE_DIR" --exclude=.git --exclude=.venv --exclude=__pycache__ \
      --exclude='*.egg-info' -cf - . | tar -C "$PREFIX/app" -xf -
fi

say "building virtualenv (this is the slow step)"
[ -d "$PREFIX/venv" ] || "$PY" -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip wheel
"$PREFIX/venv/bin/pip" install --quiet "$PREFIX/app"
say "installed RedStrike $("$PREFIX/venv/bin/redstrike" version 2>/dev/null | tail -1 || echo '(version check deferred)')"

# ---- 4. configuration ------------------------------------------------------ #
CONFIG="$PREFIX/etc/redstrike.yaml"
if [ ! -f "$CONFIG" ]; then
  say "writing default configuration to $CONFIG"
  cat > "$CONFIG" <<'YAML'
# RedStrike server configuration. Every value here is documented in the README.
runtime:
  workspace: /opt/redstrike/workspaces
  dry_run: false
  # Server default: no Tor. Enable per-engagement if your rules of engagement require it.
tor:
  enabled: false
  require_tor: false
report:
  formats: [html, json, md]
  company: "RedStrike Security"
  classification: CONFIDENTIAL
dashboard:
  host: 127.0.0.1      # put a reverse proxy in front; never expose this directly
  port: 8787
  refresh_seconds: 3
runner:
  max_workers: 4
  backend: thread
c2:
  port: 8443
  tls: true
  ttl_minutes: 45
  allow_shell: false
ai:
  enabled: false
  base_url: "http://127.0.0.1:11434"   # a local Ollama on the same host
  model: "qwen2.5:14b"
YAML
  chmod 640 "$CONFIG"
else
  say "keeping existing configuration at $CONFIG"
fi

mkdir -p "$PREFIX"/etc/redstrike.yaml.d
chmod 750 "$PREFIX/workspaces" "$PREFIX/backups" "$PREFIX/logs"

# ---- 5. systemd unit ------------------------------------------------------- #
if [ "$SERVICE" -eq 1 ] && command -v systemctl >/dev/null 2>&1 && [ "$(id -u)" -eq 0 ]; then
  say "installing systemd unit redstrike-dashboard.service"
  cat > /etc/systemd/system/redstrike-dashboard.service <<UNIT
[Unit]
Description=RedStrike engagement dashboard
Documentation=file://$PREFIX/app/README.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$USER_NAME
Group=$USER_NAME
WorkingDirectory=$PREFIX
Environment=REDSTRIKE_CONFIG=$CONFIG
Environment=PYTHONUNBUFFERED=1
ExecStart=$PREFIX/venv/bin/redstrike dashboard --workspace $PREFIX/workspaces --config $CONFIG
Restart=on-failure
RestartSec=5
# Hardening: the dashboard only reads engagement files and serves HTTP.
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$PREFIX/workspaces $PREFIX/logs
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryMax=1G
TasksMax=256

[Install]
WantedBy=multi-user.target
UNIT
  chown -R "$USER_NAME:$USER_NAME" "$PREFIX"/{app,etc,workspaces,logs,backups,venv}
  systemctl daemon-reload
  systemctl enable redstrike-dashboard.service >/dev/null
  say "service enabled (not started — run: systemctl start redstrike-dashboard)"
elif [ "$(id -u)" -eq 0 ]; then
  chown -R "$USER_NAME:$USER_NAME" "$PREFIX"/{app,etc,workspaces,logs,backups,venv} 2>/dev/null || true
fi

# ---- 6. verify ------------------------------------------------------------- #
say "verifying the installation"
"$PREFIX/venv/bin/redstrike" doctor >/dev/null 2>&1 \
  && say "doctor: ok" || warn "doctor reported issues — run '$PREFIX/venv/bin/redstrike doctor'"

cat <<DONE

RedStrike is installed at $PREFIX

  config      $CONFIG
  workspaces  $PREFIX/workspaces
  binary      $PREFIX/venv/bin/redstrike
  backups     $PREFIX/backups

Next steps
  1. edit $CONFIG (scope, dashboard token, Tor policy)
  2. start the dashboard:  systemctl start redstrike-dashboard
  3. reach it through a proxy, never directly:
       ssh -L 8787:127.0.0.1:8787 you@server     # then open http://localhost:8787
  4. take a full backup before the first engagement:
       redstrike backup create --full

DONE
