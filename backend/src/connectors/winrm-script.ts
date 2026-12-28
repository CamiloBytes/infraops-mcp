import { WINRM_SCRIPT_CORE } from "./winrm-scripts/core.js";
import { WINRM_SCRIPT_FILES } from "./winrm-scripts/files.js";
import { WINRM_SCRIPT_FIREWALL } from "./winrm-scripts/firewall.js";
import { WINRM_SCRIPT_HEADER } from "./winrm-scripts/header.js";
import { WINRM_SCRIPT_IIS } from "./winrm-scripts/iis.js";
import { WINRM_SCRIPT_TASKS } from "./winrm-scripts/tasks.js";
import { WINRM_SCRIPT_TRAILER } from "./winrm-scripts/trailer.js";
import { WINRM_SCRIPT_WINDOWS } from "./winrm-scripts/windows.js";

/**
 * Construye el script PowerShell de WinRM a partir de fragmentos por dominio.
 * Los fragmentos comparten el header (conexión y helpers) y el trailer
 * (limpieza de metadatos y serialización JSON); cada modo aparece una sola vez.
 */
export const WINRM_SCRIPT_FRAGMENTS = [
  WINRM_SCRIPT_CORE,
  WINRM_SCRIPT_FILES,
  WINRM_SCRIPT_FIREWALL,
  WINRM_SCRIPT_TASKS,
  WINRM_SCRIPT_IIS,
  WINRM_SCRIPT_WINDOWS,
] as const;

export function buildWinRmScript(): string {
  return [WINRM_SCRIPT_HEADER, ...WINRM_SCRIPT_FRAGMENTS, WINRM_SCRIPT_TRAILER].join("\n");
}

export const WINRM_SCRIPT_MODE_CONTRACT = {
  header: WINRM_SCRIPT_HEADER,
  fragments: WINRM_SCRIPT_FRAGMENTS,
  trailer: WINRM_SCRIPT_TRAILER,
} as const;
