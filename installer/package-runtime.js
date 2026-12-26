#!/usr/bin/env node
/**
 * Empaqueta el "runtime portable" de InfraOps.
 * Copia la app compilada, dependencias y crea launchers para Windows y Linux.
 * Ejecutar desde la raíz del proyecto: node installer/package-runtime.js
 */

import { mkdirSync, copyFileSync, readdirSync, statSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const RUNTIME_DIR = join(ROOT, "installer", "runtime");
const BACKEND_DIST = join(ROOT, "backend", "dist");
const FRONTEND_DIST = join(ROOT, "frontend", "dist");
const BACKEND_NODE_MODULES = join(ROOT, "backend", "node_modules");
const ROOT_NODE_MODULES = join(ROOT, "node_modules");
const CONTRACTS_DIST = join(ROOT, "contracts", "dist");

function copyDirRecursive(src, dest) {
  mkdirSync(dest, { recursive: true });
  for (const entry of readdirSync(src, { withFileTypes: true })) {
    const srcPath = join(src, entry.name);
    const destPath = join(dest, entry.name);
    if (entry.isDirectory() || entry.isSymbolicLink()) {
      // Para symlinks a directorios, copiar recursivamente el contenido
      try {
        copyDirRecursive(srcPath, destPath);
      } catch {
        // Si no se puede leer el symlink, intentar crear el directorio vacío
        mkdirSync(destPath, { recursive: true });
      }
    } else {
      const name = entry.name.toLowerCase();
      if (name.endsWith(".map")) continue;
      try {
        copyFileSync(srcPath, destPath);
      } catch {
        // Ignorar archivos bloqueados o con permisos restrictivos
      }
    }
  }
}

function cleanRuntime() {
  if (statSync(RUNTIME_DIR, { throwIfNoEntry: false })) {
    rmSync(RUNTIME_DIR, { recursive: true, force: true });
  }
  mkdirSync(RUNTIME_DIR, { recursive: true });
}

console.log("📦 Empaquetando runtime portable de InfraOps...");

cleanRuntime();

// Copiar dist del backend
console.log("   Copiando backend/dist...");
copyDirRecursive(BACKEND_DIST, join(RUNTIME_DIR, "backend", "dist"));

// Copiar dist del frontend (archivos estáticos servidos por Express)
console.log("   Copiando frontend/dist...");
copyDirRecursive(FRONTEND_DIST, join(RUNTIME_DIR, "frontend", "dist"));

// Copiar contratos compilados
if (statSync(CONTRACTS_DIST, { throwIfNoEntry: false })) {
  console.log("   Copiando contracts/dist...");
  copyDirRecursive(CONTRACTS_DIST, join(RUNTIME_DIR, "contracts", "dist"));
}

// Copiar node_modules del backend y raíz (necesarios para la app)
console.log("   Copiando node_modules (esto puede tardar)...");
copyDirRecursive(BACKEND_NODE_MODULES, join(RUNTIME_DIR, "node_modules"));
copyDirRecursive(ROOT_NODE_MODULES, join(RUNTIME_DIR, "node_modules"));

// Copiar package.json del backend para referencia
copyFileSync(join(ROOT, "backend", "package.json"), join(RUNTIME_DIR, "package.json"));

// --- Launcher Windows (start.bat) ---
const startBat = [
  "@echo off",
  "setlocal",
  "",
  ":: Directorio donde está este script",
  'set "APP_DIR=%~dp0"',
  "",
  ":: Variable de entorno para datos (se sobrescribe con infraops.env si existe)",
  'if exist "%APP_DIR%\\infraops.env" (',
  '    for /f "usebackq tokens=* delims=" %%a in ("%APP_DIR%\\infraops.env") do set "%%a"',
  ")",
  "",
  ":: Puerto por defecto",
  "if not defined PORT set PORT=3000",
  "if not defined BIND_HOST set BIND_HOST=127.0.0.1",
  "if not defined NODE_ENV set NODE_ENV=development",
  "",
  ":: Buscar node.exe (embebido o del sistema)",
  'if exist "%APP_DIR%\\node\\node.exe" (',
  '    set "NODE=%APP_DIR%\\node\\node.exe"',
  ") else (",
  '    set "NODE=node"',
  ")",
  "",
  "echo InfraOps iniciándose en %BIND_HOST%:%PORT%...",
  "echo Abra http://localhost:%PORT% en su navegador.",
  "echo.",
  "",
  '"%NODE%" "%APP_DIR%\\backend\\dist\\index.js"',
  "endlocal",
  ""
].join("\n");

// --- Launcher Linux (start.sh) ---
// Usamos strings normales (no template literals) para evitar que JS interprete ${} de Bash
const startSh = [
  "#!/usr/bin/env bash",
  "set -euo pipefail",
  "",
  'APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
  "",
  "# Cargar variables de entorno si existen",
  'if [[ -f "$APP_DIR/infraops.env" ]]; then',
  "    # shellcheck source=/dev/null",
  '    source "$APP_DIR/infraops.env"',
  "fi",
  "",
  'export PORT="${PORT:-3000}"',
  'export BIND_HOST="${BIND_HOST:-127.0.0.1}"',
  'export NODE_ENV="${NODE_ENV:-development}"',
  "",
  "# Buscar node (embebido o del sistema)",
  'if [[ -x "$APP_DIR/node/bin/node" ]]; then',
  '    export PATH="$APP_DIR/node/bin:$PATH"',
  '    NODE_CMD="node"',
  "elif command -v node >/dev/null 2>&1; then",
  '    NODE_CMD="node"',
  "else",
  '    echo "Error: No se encontró Node.js. Instale Node.js o incluya un runtime embebido." >&2',
  "    exit 1",
  "fi",
  "",
  'echo "InfraOps iniciándose en ${BIND_HOST}:${PORT}..."',
  'echo "Abra http://localhost:${PORT} en su navegador."',
  "echo.",
  "",
  'exec "$NODE_CMD" "$APP_DIR/backend/dist/index.js"',
  ""
].join("\n");

// Escribir launchers
writeFileSync(join(RUNTIME_DIR, "start.bat"), startBat, { encoding: "utf8" });
writeFileSync(join(RUNTIME_DIR, "start.sh"), startSh, { encoding: "utf8" });

// Hacer ejecutable start.sh en Linux (ignorar error en Windows)
try {
  const { chmodSync } = await import("node:fs");
  chmodSync(join(RUNTIME_DIR, "start.sh"), 0o755);
} catch {
  // chmod no disponible en Windows, ignorar
}

// Archivo de entorno de ejemplo
writeFileSync(
  join(RUNTIME_DIR, "infraops.env.example"),
  [
    "# Configuración de InfraOps",
    "# Copie este archivo a infraops.env y ajuste los valores.",
    "",
    "INFRAOPS_RUNTIME_DIR=",
    "NODE_ENV=production",
    "PORT=3000",
    "BIND_HOST=0.0.0.0",
    "DATABASE_URL=",
    "PUBLIC_URL=http://localhost:3000",
    "SESSION_SECRET=",
    "CREDENTIAL_ENCRYPTION_KEY=",
    ""
  ].join("\n"),
  { encoding: "utf8" }
);

console.log("✅ Runtime portable listo en:", RUNTIME_DIR);
console.log("   Use installer/install.ps1 (Windows) o installer/install.sh (Linux) para instalar.");
