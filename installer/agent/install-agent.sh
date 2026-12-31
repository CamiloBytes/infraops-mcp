#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--help" || $# -lt 4 ]]; then
  echo "Uso: $0 <gateway-host> <gateway-user> <tunnel-port> <gateway-ssh-port> [local-ssh-port]" >&2
  echo "Ejemplo: $0 192.168.243.130 infraops-agent 22022 22 22" >&2
  exit 1
fi

GATEWAY_HOST="$1"
GATEWAY_USER="$2"
TUNNEL_PORT="$3"
GATEWAY_PORT="$4"
LOCAL_SSH_PORT="${5:-22}"
AGENT_USER=infraops-agent
AGENT_HOME=/var/lib/infraops-agent
AGENT_KEY="${AGENT_HOME}/.ssh/id_ed25519_infraops"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[[ "$TUNNEL_PORT" =~ ^[0-9]{1,5}$ ]] && (( TUNNEL_PORT >= 1 && TUNNEL_PORT <= 65535 )) || { echo "tunnel-port invalido" >&2; exit 1; }
[[ "$GATEWAY_PORT" =~ ^[0-9]{1,5}$ ]] && (( GATEWAY_PORT >= 1 && GATEWAY_PORT <= 65535 )) || { echo "gateway-ssh-port invalido" >&2; exit 1; }

if ! id "$AGENT_USER" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir "$AGENT_HOME" --shell /usr/sbin/nologin "$AGENT_USER"
fi
install -d -m 0700 -o "$AGENT_USER" -g "$AGENT_USER" "${AGENT_HOME}/.ssh"
if [[ ! -f "$AGENT_KEY" ]]; then
  ssh-keygen -q -t ed25519 -N "" -C "infraops-agent@$(hostname)" -f "$AGENT_KEY"
fi
chown "$AGENT_USER:$AGENT_USER" "$AGENT_KEY" "${AGENT_KEY}.pub"
chmod 0600 "$AGENT_KEY"
chmod 0644 "${AGENT_KEY}.pub"

install -m 0755 -o root -g root "${SCRIPT_DIR}/infraops-agent" /usr/local/bin/infraops-agent
cat > /etc/infraops-agent.conf <<EOF
INFRAOPS_GATEWAY_HOST=${GATEWAY_HOST}
INFRAOPS_GATEWAY_PORT=${GATEWAY_PORT}
INFRAOPS_GATEWAY_USER=${GATEWAY_USER}
INFRAOPS_TUNNEL_PORT=${TUNNEL_PORT}
INFRAOPS_LOCAL_SSH_PORT=${LOCAL_SSH_PORT}
INFRAOPS_AGENT_KEY=${AGENT_KEY}
INFRAOPS_KNOWN_HOSTS=${AGENT_HOME}/.ssh/known_hosts_infraops
EOF
chown root:"$AGENT_USER" /etc/infraops-agent.conf
chmod 0640 /etc/infraops-agent.conf

install -m 0644 -o root -g root "${SCRIPT_DIR}/infraops-agent.service" /etc/systemd/system/infraops-agent.service
systemctl daemon-reload
systemctl enable --now infraops-agent.service
systemctl --no-pager --full status infraops-agent.service || true

echo
echo "Clave pública del agente (añádela en ${GATEWAY_USER}@${GATEWAY_HOST} con permitlisten=127.0.0.1:${TUNNEL_PORT}):"
cat "${AGENT_KEY}.pub"
