import { mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

/**
 * Resuelve el directorio donde la app guarda sus datos de ejecución
 * (configuración, secretos, certificados y base de datos embebida).
 *
 * Sistemas soportados: Linux (servidor) y Windows.
 *
 * Prioridad:
 * 1. `INFRAOPS_RUNTIME_DIR` (explícito; lo fija el instalador en instalaciones globales).
 * 2. Por usuario según la plataforma:
 *    - Linux: `$XDG_DATA_HOME/infraops` o `~/.local/share/infraops`.
 *    - Windows: `%LOCALAPPDATA%\InfraOps`.
 *
 * En instalaciones globales, el instalador fija `INFRAOPS_RUNTIME_DIR` a:
 *    - Linux: `/var/opt/infraops`.
 *    - Windows: `%ProgramData%\InfraOps`.
 *
 * Las rutas se obtienen de variables de entorno y convenciones (FHS, XDG Base
 * Directory y Known Folders de Windows), por lo que son independientes del
 * idioma del sistema operativo.
 */
export function runtimeDirectory(): string {
  const override = process.env.INFRAOPS_RUNTIME_DIR?.trim();
  if (override) return resolve(override);

  if (process.platform === "win32") {
    const localAppData = process.env.LOCALAPPDATA?.trim() || join(homedir(), "AppData", "Local");
    return join(localAppData, "InfraOps");
  }

  const dataHome = process.env.XDG_DATA_HOME?.trim() || join(homedir(), ".local", "share");
  return join(dataHome, "infraops");
}

/** Devuelve el directorio de runtime y lo crea si no existe (permisos 0700). */
export function ensureRuntimeDirectory(): string {
  const directory = runtimeDirectory();
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  return directory;
}
