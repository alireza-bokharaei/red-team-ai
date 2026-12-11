#!/usr/bin/env bash
# RedStrike installer — idempotent, no root required for the Python side.
#
#   ./install.sh              install into ./.venv
#   ./install.sh --system     install into the active python environment
#   ./install.sh --tools      also install the optional Kali security toolchain
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="venv"
WITH_TOOLS=0

for arg in "$@"; do
  case "$arg" in
    --system) MODE="system" ;;
    --tools)  WITH_TOOLS=1 ;;
    --help|-h)
      sed -n '2,9p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || fail "python3 not found"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
  || fail "Python 3.9+ required (found $("$PY" -V 2>&1))"

say "Python $("$PY" -c 'import platform;print(platform.python_version())') detected"

if [ "$MODE" = "venv" ]; then
  if [ ! -d "$ROOT/.venv" ]; then
    say "creating virtual environment at .venv"
    "$PY" -m venv "$ROOT/.venv"
  fi
  # shellcheck disable=SC1091
  source "$ROOT/.venv/bin/activate"
  PIP="python -m pip"
else
  PIP="$PY -m pip"
fi

say "upgrading pip"
$PIP install --quiet --upgrade pip setuptools wheel

say "installing redstrike (editable) + core dependencies"
$PIP install --quiet -e "$ROOT"
$PIP install --quiet 'requests>=2.28' 'PySocks>=1.7.1' 'rich>=13.0' 'jinja2>=3.1' 'PyYAML>=6.0' 'typer>=0.9'

say "verifying imports"
python - <<'PY'
import importlib, sys
missing = [m for m in ("requests", "rich", "jinja2", "yaml", "typer", "socks") if not importlib.util.find_spec(m)]
if missing:
    print("missing modules: " + ", ".join(missing)); sys.exit(1)
import redstrike
print(f"redstrike {redstrike.__version__} OK")
PY

# --- PDF engine (optional, best effort) --------------------------------------
if python -c 'import weasyprint' >/dev/null 2>&1; then
  say "weasyprint present — PDF export enabled"
elif command -v chromium >/dev/null 2>&1 || command -v wkhtmltopdf >/dev/null 2>&1; then
  say "chromium/wkhtmltopdf found — PDF export enabled"
else
  warn "no PDF engine found. HTML/MD/JSON/CSV work fine."
  warn "for PDF: pip install weasyprint && sudo apt install -y libpango-1.0-0"
fi

# --- Tor --------------------------------------------------------------------
if command -v tor >/dev/null 2>&1; then
  say "tor binary found"
else
  warn "tor is not installed — run with --no-tor or install it:"
  warn "  sudo apt install -y tor tor-geoipdb torsocks proxychains4"
fi

# --- optional external toolchain -------------------------------------------
if [ "$WITH_TOOLS" -eq 1 ]; then
  command -v apt-get >/dev/null 2>&1 || fail "--tools needs apt (Kali/Debian/Ubuntu)"
  say "installing optional security toolchain (this takes a while)"
  sudo apt-get update -qq
  sudo apt-get install -y \
    nmap masscan nikto whatweb wafw00f gobuster dirsearch sqlmap hydra john \
    enum4linux smbclient snmp ldap-utils dnsutils whois theharvester commix \
    seclists dirb tor torsocks proxychains4 exploitdb jq curl openssh-client \
    || warn "some packages failed to install — the framework will use fallbacks"
fi

cat <<EOF

$(printf '\033[1;32m✔ RedStrike installed\033[0m')

  activate : source "$ROOT/.venv/bin/activate"      # (venv mode)
  verify   : redstrike doctor --tor
  tools    : redstrike tools install-plan
  playbooks: redstrike playbooks
  run      : redstrike run <target> --i-have-authorization --authorization-ref "<ref>"

  Read SECURITY.md first. Authorised testing only.
EOF
