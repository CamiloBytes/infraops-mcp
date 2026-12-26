#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Cargar variables de entorno si existen
if [[ -f "$APP_DIR/infraops.env" ]]; then
    # shellcheck source=/dev/null
    source "$APP_DIR/infraops.env"
fi

export PORT="${PORT:-3000}"
export BIND_HOST="${BIND_HOST:-127.0.0.1}"
export NODE_ENV="${NODE_ENV:-development}"

# Buscar node (embebido o del sistema)
if [[ -x "$APP_DIR/node/bin/node" ]]; then
    export PATH="$APP_DIR/node/bin:$PATH"
    NODE_CMD="node"
elif command -v node >/dev/null 2>&1; then
    NODE_CMD="node"
else
    echo "Error: No se encontró Node.js. Instale Node.js o incluya un runtime embebido." >&2
    exit 1
fi

echo "InfraOps iniciándose en ${BIND_HOST}:${PORT}..."
echo "Abra http://localhost:${PORT} en su navegador."
echo.

exec "$NODE_CMD" "$APP_DIR/backend/dist/index.js"
