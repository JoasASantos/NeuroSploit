#!/usr/bin/env bash
# NeuroSploit install script
# Usage: ./install.sh
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
rand(){ head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── Which toolbox ──────────────────────────────────────────────────────
# Default: the console on the Kali image, tools on PATH inside the container.
# --light: no toolbox. Right when the offensive terminal is not what you want from
# this install; if you are already on your own Kali, run the console on it directly
# instead (console/: npm install && npm run build && npm start) and use only
# `docker compose up -d postgres` from here.
LIGHT=""
for arg in "$@"; do
  case "$arg" in
    --light) LIGHT=1 ;;
    -h|--help)
      printf 'Usage: ./install.sh [--light]\n\n'
      printf '  --light   build the console without the Kali toolbox (no nmap, sqlmap, metasploit)\n'
      exit 0 ;;
  esac
done


# ── Environment setup ──────────────────────────────────────────────────
if [ ! -f .env ]; then
  info "Creating .env from template..."
  cp .env.example .env
  ok ".env created"
fi

# Normalize CRLF if present
grep -q $'\r' .env 2>/dev/null && sed -i.bak 's/\r$//' .env && rm -f .env.bak && ok ".env converted CRLF → LF"

set_env(){
  local key="$1" value="$2" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$value" '
    $0 ~ "^" k "=" { print k "=" v; found=1; next }
    { print }
    END { if (!found) print k "=" v }
  ' .env > "$tmp"
  chmod --reference=.env "$tmp" 2>/dev/null || true
  mv "$tmp" .env
}

# The memory graph and attack path live in PostgreSQL so they outlive the container.
if ! grep -q '^POSTGRES_PASSWORD=[^[:space:]]' .env 2>/dev/null; then
  set_env POSTGRES_PASSWORD "$(rand)"
  ok "POSTGRES_PASSWORD generated"
fi

# Generate secrets if not set. NEUROSPLOIT_SECRET is what the console derives its
# encryption key from; change it later and the provider keys already stored with it
# can no longer be read.
if ! grep -q '^NEUROSPLOIT_SECRET=[^[:space:]]' .env 2>/dev/null; then
  set_env NEUROSPLOIT_SECRET "$(rand)"
  ok "NEUROSPLOIT_SECRET generated"
fi

# The first account, created by the console on first boot.
if ! grep -q '^NEUROSPLOIT_ADMIN_PASSWORD=[^[:space:]]' .env 2>/dev/null; then
  DEFAULT_PASS="$(rand)"
  set_env NEUROSPLOIT_ADMIN_PASSWORD "$DEFAULT_PASS"
  ok "First account: admin@neurosploit.local / $DEFAULT_PASS"
  echo ""
  printf '\033[1;33m  ╔══════════════════════════════════════════════╗\033[0m\n'
  printf '\033[1;33m  ║  \033[1;37mDefault Login Credentials\033[1;33m                   ║\033[0m\n'
  printf '\033[1;33m  ║  \033[0;36mEmail:    \033[1;37madmin@neurosploit.local\033[1;33m           ║\033[0m\n'
  printf '\033[1;33m  ║  \033[0;36mPassword: \033[1;37m%-24s\033[1;33m    ║\033[0m\n' "$DEFAULT_PASS"
  printf '\033[1;33m  ║  \033[0;33mChange after first login!\033[1;33m                   ║\033[0m\n'
  printf '\033[1;33m  ╚══════════════════════════════════════════════╝\033[0m\n'
  echo ""
else
  info "NEUROSPLOIT_ADMIN_PASSWORD already set"
fi

# ── Docker check ───────────────────────────────────────────────────────
COMPOSE_CMD=""
if command -v docker >/dev/null 2>&1; then
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD="docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE_CMD="docker-compose"
  fi
fi

if [ -z "$COMPOSE_CMD" ]; then
  die "Docker Compose not found. Install Docker: https://docs.docker.com/get-docker/"
fi

ok "Docker Compose: $COMPOSE_CMD"

# ── Build ──────────────────────────────────────────────────────────────
# Order is load-bearing: the console image is FROM neurosploit-kali:local, so
# the toolbox has to exist before the second build can resolve its base.
if [ -n "$LIGHT" ]; then
  set_env NS_BASE "node:26-slim"
  warn "--light: building without the toolbox. The offensive terminal will have nothing to run."
  info "Building the console..."
  NS_BASE="node:26-slim" $COMPOSE_CMD build neurosploit
else
  set_env NS_BASE "neurosploit-kali:local"
  info "Building the Kali toolbox image (first run pulls ~2GB and needs ~8GB free, takes a while)..."
  $COMPOSE_CMD --profile build-only build kali-base

  info "Building the console on top of it..."
  $COMPOSE_CMD build neurosploit
fi

ok "Images built"

# ── Start ──────────────────────────────────────────────────────────────
info "Starting PostgreSQL and the console..."
$COMPOSE_CMD up -d postgres neurosploit

info "Waiting for the console..."
PORT="$(grep -E '^NS_PORT=' .env 2>/dev/null | cut -d= -f2)"
PORT="${PORT:-8787}"
READY=""
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then
    READY=1
    ok "Console ready"
    break
  fi
  sleep 1
done
[ -n "$READY" ] || warn "The console did not answer on port $PORT within 60s. Check: $COMPOSE_CMD logs neurosploit"

echo ""
if [ -n "$LIGHT" ]; then
  ok "NeuroSploit is running — console and engine, without the toolbox."
else
  ok "NeuroSploit is running — console, engine and toolbox in one Kali container."
fi
echo ""
printf '\033[1;36m  Web console: \033[1;37mhttp://localhost:%s\033[0m\n' "$PORT"
printf '\033[1;36m  Login:       \033[1;37madmin@neurosploit.local / (shown above, or in .env)\033[0m\n'
printf '\033[1;36m  Data:        \033[1;37mneurosploit-data volume; memory graph in PostgreSQL (pgdata)\033[0m\n'
echo ""
printf '\033[0;33m  Commands:\033[0m\n'
printf '    docker compose logs -f neurosploit   # watch logs\n'
printf '    docker compose exec neurosploit bash # shell inside Kali\n'
printf '    docker compose down                  # stop (keeps the database)\n'
printf '    docker compose up -d                 # start again\n'
echo ""
