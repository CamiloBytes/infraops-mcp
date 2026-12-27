#!/usr/bin/env bash
# Instalador de InfraOps — Linux (Ubuntu Server / Debian Server)
# Modelo: global (todos los usuarios, requiere sudo) o por usuario (sin permisos)

set -euo pipefail

# --- Valores por defecto ---
INSTALL_MODE="${INSTALL_MODE:-user}"   # "global" | "user"
INSTALL_DIR="${INSTALL_DIR:-}"
LAUNCH="${LAUNCH:-false}"

# Colores para salida
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${CYAN}==============================================${NC}"
echo -e "${CYAN}   Instalador de InfraOps (Linux)${NC}"
echo -e "${CYAN}==============================================${NC}"
echo ""

# --- Determinar rutas por defecto según el modo ---
if [[ "$INSTALL_MODE" == "global" ]]; then
  DEFAULT_INSTALL_DIR="/opt/infraops"
  DEFAULT_DATA_DIR="/var/opt/infraops"
else
  DEFAULT_INSTALL_DIR="$HOME/.local/opt/infraops"
  DEFAULT_DATA_DIR="$HOME/.local/share/infraops"
fi

# Si no se pasó ruta, usar por defecto
if [[ -z "$INSTALL_DIR" ]]; then
  INSTALL_DIR="$DEFAULT_INSTALL_DIR"
fi
DATA_DIR="$DEFAULT_DATA_DIR"

echo -e "${YELLOW}Modo de instalación:${NC} $INSTALL_MODE"
echo -e "${YELLOW}Directorio de instalación:${NC} $INSTALL_DIR"
echo -e "${YELLOW}Directorio de datos:${NC} $DATA_DIR"
echo ""

# --- Validar modo ---
if [[ "$INSTALL_MODE" != "global" && "$INSTALL_MODE" != "user" ]]; then
  echo -e "${RED}Error: INSTALL_MODE debe ser 'global' o 'user'.${NC}"
  exit 1
fi

# --- Detectar el runtime portable (carpeta 'runtime' junto a este script) ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_SOURCE="$SCRIPT_DIR/runtime"

if [[ ! -d "$RUNTIME_SOURCE" ]]; then
  echo -e "${RED}Error: No se encontró la carpeta 'runtime' junto al instalador.${NC}"
  echo -e "${RED}Ejecute primero el empaquetado del runtime.${NC}"
  exit 1
fi

# --- Crear directorios ---
mkdir -p "$INSTALL_DIR"
mkdir -p "$DATA_DIR"

# --- Copiar runtime portable ---
echo -e "${CYAN}Copiando archivos a $INSTALL_DIR...${NC}"
cp -r "$RUNTIME_SOURCE/"* "$INSTALL_DIR/"

# --- Configurar variables de entorno de ejecución (ambos modos) ---
# NODE_ENV=development permite abrir el asistente HTTP antes de tener certificado.
# Una vez instalado, el asistente fija la URL HTTPS y el certificado en config.json.
ENV_FILE="$INSTALL_DIR/infraops.env"
cat > "$ENV_FILE" <<EOF
INFRAOPS_RUNTIME_DIR=$DATA_DIR
NODE_ENV=development
PORT=3000
BIND_HOST=0.0.0.0
EOF
echo -e "${GREEN}Archivo de entorno creado: $ENV_FILE${NC}"

# --- Hacer ejecutables ---
chmod +x "$INSTALL_DIR/start.sh" 2>/dev/null || true
chmod +x "$INSTALL_DIR/node" 2>/dev/null || true

# --- Crear acceso directo en Escritorio (si existe) ---
DESKTOP="$HOME/Desktop"
if [[ -d "$DESKTOP" ]]; then
  DESKTOP_SHORTCUT="$DESKTOP/InfraOps.desktop"
  cat > "$DESKTOP_SHORTCUT" <<EOF
[Desktop Entry]
Name=InfraOps
Exec=$INSTALL_DIR/start.sh
Icon=
Type=Application
Terminal=false
Comment=Iniciar InfraOps
EOF
  chmod +x "$DESKTOP_SHORTCUT"
  echo -e "${GREEN}Acceso directo creado en Escritorio.${NC}"
fi

# --- Mostrar instrucciones ---
echo ""
echo -e "${CYAN}==============================================${NC}"
echo -e "${CYAN}   Instalación completada${NC}"
echo -e "${CYAN}==============================================${NC}"
echo ""
echo -e "${YELLOW}Para iniciar InfraOps:${NC}"
echo -e "  Ejecute: ${WHITE:-}$INSTALL_DIR/start.sh${NC}"
echo ""
echo -e "${YELLOW}La primera vez se abrirá el asistente de configuración en:${NC}"
echo -e "  http://127.0.0.1:3000${NC}"
echo ""
echo -e "${YELLOW}Los datos se guardan en:${NC} $DATA_DIR"
echo ""

if [[ "$LAUNCH" == "true" ]]; then
  echo -e "${CYAN}Iniciando InfraOps...${NC}"
  "$INSTALL_DIR/start.sh"
fi
