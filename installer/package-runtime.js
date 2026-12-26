#!/usr/bin/env node
/**
 * Empaqueta el "runtime portable" de InfraOps.
 *
 * Usa `pnpm deploy` para generar un backend autocontenido (con su node_modules
 * completo, incluyendo dependencias transitivas como `exit-hook`), copia el
 * frontend compilado y crea los launchers para Windows y Linux.
 *
 * Ejecutar desde la raíz del proyecto: node installer/package-runtime.js
 * Requiere que el build esté hecho (pnpm build).
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, copyFileSync, readFileSync, readdirSync, statSync, writeFileSync, rmSync, chmodSync, existsSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const RUNTIME_DIR = join(ROOT, "installer", "runtime");
const BACKEND_DIR = join(RUNTIME_DIR, "backend");
const FRONTEND_SRC = join(ROOT, "frontend", "dist");
const FRONTEND_DEST = join(RUNTIME_DIR, "frontend", "dist");
const BACKEND_ENTRY = join(ROOT, "backend", "dist", "index.js");

function copyDirRecursive(src, dest) {
  mkdirSync(dest, { recursive: true });
  for (const entry of readdirSync(src, { withFileTypes: true })) {
    const srcPath = join(src, entry.name);
    const destPath = join(dest, entry.name);
    if (entry.isDirectory() || entry.isSymbolicLink()) {
      try {
        copyDirRecursive(srcPath, destPath);
      } catch {
        mkdirSync(destPath, { recursive: true });
      }
    } else {
      if (entry.name.toLowerCase().endsWith(".map")) continue;
      try {
        copyFileSync(srcPath, destPath);
      } catch {
        // Ignorar archivos bloqueados
      }
    }
  }
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: ROOT,
    stdio: "inherit",
    shell: process.platform === "win32",
    ...options,
  });
  if (result.status !== 0) {
    throw new Error(`El comando falló: ${command} ${args.join(" ")}`);
  }
}

console.log("📦 Empaquetando runtime portable de InfraOps...");

// Verificar que el build exista
if (!existsSync(BACKEND_ENTRY)) {
  console.error("❌ No se encontró backend/dist/index.js. Ejecuta primero: pnpm build");
  process.exit(1);
}
if (!existsSync(FRONTEND_SRC)) {
  console.error("❌ No se encontró frontend/dist. Ejecuta primero: pnpm build");
  process.exit(1);
}

// Limpiar runtime previo
if (statSync(RUNTIME_DIR, { throwIfNoEntry: false })) {
  rmSync(RUNTIME_DIR, { recursive: true, force: true });
}
mkdirSync(RUNTIME_DIR, { recursive: true });

// Generar backend autocontenido con pnpm deploy en modo hoisted
// (dependencias planas, sin symlinks/junctions: se puede copiar con robocopy/cp en cualquier SO).
console.log("   Generando backend desplegable con pnpm deploy (node-linker=hoisted)...");
run("pnpm", ["--config.node-linker=hoisted", "--filter", "@infraops/backend", "deploy", "installer/runtime/backend"]);

// Workaround Windows: embedded-postgres ejecuta fs.chmod sobre postgres.exe al iniciar.
// En Windows el chmod no aplica y, si la app está en Program Files y corre con un usuario
// estándar, falla con EPERM. Lo desactivamos en win32 (no afecta Linux).
const epFile = join(BACKEND_DIR, "node_modules", "embedded-postgres", "dist", "index.js");
if (existsSync(epFile)) {
  const epSource = readFileSync(epFile, "utf8");
  const needle = "if ((stat.mode & BIN_PERMISSIONS) !== BIN_PERMISSIONS) {";
  const replacement = 'if (process.platform !== "win32" && (stat.mode & BIN_PERMISSIONS) !== BIN_PERMISSIONS) {';
  if (epSource.includes(needle)) {
    writeFileSync(epFile, epSource.replace(needle, replacement), "utf8");
    console.log("   Aplicado parche Windows a embedded-postgres (sin chmod innecesario)");
  } else {
    console.warn("   Aviso: no se encontró el patrón esperado en embedded-postgres; no se aplicó el parche");
  }
}

// Copiar frontend compilado (Express sirve estos archivos estáticos)
console.log("   Copiando frontend/dist...");
copyDirRecursive(FRONTEND_SRC, FRONTEND_DEST);

// --- Launcher Windows (start.bat) ---
const startBat = [
  "@echo off",
  "setlocal",
  "",
  'set "APP_DIR=%~dp0"',
  "",
  'if exist "%APP_DIR%\\infraops.env" (',
  '    for /f "usebackq tokens=* delims=" %%a in ("%APP_DIR%\\infraops.env") do set "%%a"',
  ")",
  "",
  "if not defined PORT set PORT=3000",
  "if not defined BIND_HOST set BIND_HOST=127.0.0.1",
  "if not defined NODE_ENV set NODE_ENV=development",
  "",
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
const startSh = [
  "#!/usr/bin/env bash",
  "set -euo pipefail",
  "",
  'APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
  "",
  'if [[ -f "$APP_DIR/infraops.env" ]]; then',
  "    # shellcheck source=/dev/null",
  '    source "$APP_DIR/infraops.env"',
  "fi",
  "",
  'export PORT="${PORT:-3000}"',
  'export BIND_HOST="${BIND_HOST:-127.0.0.1}"',
  'export NODE_ENV="${NODE_ENV:-development}"',
  "",
  "# Buscar node (embebido primero, luego del sistema)",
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
  "echo",
  "",
  'exec "$NODE_CMD" "$APP_DIR/backend/dist/index.js"',
  ""
].join("\n");

writeFileSync(join(RUNTIME_DIR, "start.bat"), startBat, { encoding: "utf8" });
writeFileSync(join(RUNTIME_DIR, "start.sh"), startSh, { encoding: "utf8" });
try {
  chmodSync(join(RUNTIME_DIR, "start.sh"), 0o755);
} catch {
  // En Windows no aplica chmod; se ignora
}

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
console.log("   Ejecute installer/runtime/start.sh (Linux) o installer/runtime/start.bat (Windows).");
