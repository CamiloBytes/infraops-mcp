import { z } from "zod";
import type { WindowsUpdateCategoryKey } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const protectedWindowsProcesses = new Set([
  "system", "idle", "registry", "memory compression", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
  "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
]);
export function isProtectedWindowsProcess(name: string): boolean {
  return protectedWindowsProcesses.has(name.trim().toLowerCase());
}
const windowsProcessNameSchema = z.string().trim().min(1, "Indica el nombre del proceso.").max(260)
  .regex(/^[A-Za-z0-9_.() -]+$/, "El nombre del proceso contiene caracteres no permitidos.")
  .refine(noWildcards, "El nombre del proceso no puede contener comodines ni caracteres de control.")
  .refine((value) => !isProtectedWindowsProcess(value), "No se puede terminar un proceso crítico del sistema.");
const windowsProcessTerminateSchema = z.object({
  pid: z.number().int("El PID debe ser un entero.").min(1, "El PID debe ser mayor que cero.").max(2147483647, "El PID no es válido."),
  processName: windowsProcessNameSchema,
}).strict();
const windowsUpdateInstallSchema = z.object({
  kbArticleIds: z.array(z.string().trim().regex(/^KB\d{5,8}$/i, "Cada actualización debe ser un KB válido (KB + 5 a 8 dígitos)."))
    .min(1, "Indica al menos una actualización KB.")
    .max(10, "No se pueden instalar más de 10 actualizaciones a la vez.")
    .refine((values) => new Set(values.map((value) => value.toUpperCase())).size === values.length, "No repitas identificadores KB."),
}).strict();
const windowsUpdateInstallByCategorySchema = z.object({
  category: z.enum(["security", "critical", "definition"], { message: "La categoría debe ser security, critical o definition." }),
  maxUpdates: z.number().int("El máximo de actualizaciones debe ser un entero.")
    .min(1, "El máximo de actualizaciones debe estar entre 1 y 20.")
    .max(20, "El máximo de actualizaciones debe estar entre 1 y 20.")
    .default(10),
}).strict();
const windowsUpdateCategoryIds: Record<WindowsUpdateCategoryKey, string> = {
  security: "0fa1201d-4330-4fa8-8ae9-b877473b6441",
  critical: "e6cf1350-c01b-414d-a61f-263d14d133b4",
  definition: "e0789628-ce08-4437-be74-2495b842f43b",
};

function normalizeKbArticleIds(params: Record<string, unknown>): Record<string, unknown> {
  return {
    ...params,
    kbArticleIds: Array.isArray(params.kbArticleIds) ? params.kbArticleIds.map((value) => String(value).toUpperCase()) : params.kbArticleIds,
  };
}

function kbArticleIds(params: Record<string, unknown>): string[] {
  return Array.isArray(params.kbArticleIds) ? params.kbArticleIds.map((value) => String(value).toUpperCase()) : [];
}

export const windowsHostOperations = [
  defineOperation({
    id: "windows.process.terminate",
    version: 1,
    title: "Terminar proceso de Windows",
    description: "Termina por PID un proceso existente verificando que el nombre coincida y bloqueando procesos críticos del sistema. No es reversible. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsProcessTerminateSchema,
    summarize: (params: { pid: number; processName: string }) => `Terminar proceso "${params.processName}" (PID ${params.pid})`,
    connectorCapability: "windows.process",
    async readState({ connector, server, credentials, params }) {
      const pid = Number(params.pid);
      const state = await connector.getWindowsProcessState(server, credentials, pid);
      return { value: state.exists ? "present" : "absent", target: `process:${pid}`, snapshot: { name: state.name } };
    },
    requestedValue: () => "absent",
    validateState(state, { params }) {
      const actualName = String((state.snapshot as { name?: string } | undefined)?.name ?? "");
      if (state.value !== "present" || !actualName) failPrecondition("El proceso no existe");
      if (actualName.toLowerCase() !== String(params.processName).toLowerCase()) failPrecondition("El PID no corresponde al proceso indicado");
      if (isProtectedWindowsProcess(actualName)) failPrecondition("No se puede terminar un proceso crítico del sistema.");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      await connector.terminateWindowsProcess(server, credentials, Number(params.pid), String(params.processName));
    },
  }),
  defineOperation({
    id: "windows.update.install",
    version: 1,
    title: "Instalar actualizaciones Windows por KB",
    description: "Busca actualizaciones pendientes de Windows Update/WSUS por KB, las descarga e instala con Windows Update Agent y verifica su instalación. Puede requerir reinicio y no es reversible. Requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 900_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsUpdateInstallSchema,
    summarize: (params: { kbArticleIds: string[] }) => `Instalar actualizaciones ${params.kbArticleIds.join(", ")}`,
    connectorCapability: "windows.update",
    normalizeParams: normalizeKbArticleIds,
    async readState({ connector, server, credentials, params }) {
      const kbs = kbArticleIds(params);
      const status = await connector.getWindowsUpdateStatus(server, credentials, kbs);
      const allPending = kbs.every((kb) => {
        const entry = status.updates.find((item) => item.kb.toUpperCase() === kb);
        return entry?.pending === true && entry.installed !== true;
      });
      const allInstalled = kbs.every((kb) => {
        const entry = status.updates.find((item) => item.kb.toUpperCase() === kb);
        return entry?.installed === true && entry.pending !== true;
      });
      const value = allPending ? "pending" : allInstalled ? "installed" : "mixed";
      return { value, target: `windows_update:${kbs.join(",")}`, snapshot: { updates: status.updates } };
    },
    requestedValue: () => "installed",
    validateState(state) {
      if (state.value !== "pending") failPrecondition("Todas las actualizaciones indicadas deben estar pendientes antes de instalar");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      await connector.installWindowsUpdates(server, credentials, kbArticleIds(params));
    },
    resultExtras(state) {
      if (state.snapshot && typeof state.snapshot === "object" && "updates" in state.snapshot) {
        return { updates: (state.snapshot as { updates?: unknown }).updates };
      }
      return {};
    },
  }),
  defineOperation({
    id: "windows.update.install_by_category",
    version: 1,
    title: "Instalar actualizaciones Windows por categoría",
    description: "Selecciona actualizaciones pendientes de Windows Update/WSUS por categoría canónica (security, critical o definition), las descarga e instala con Windows Update Agent y verifica que no queden pendientes en esa categoría. Exige que todas las pendientes quepan en maxUpdates. Puede requerir reinicio y no es reversible. Requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 900_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsUpdateInstallByCategorySchema,
    summarize: (params: { category: string; maxUpdates: number }) => `Instalar actualizaciones de categoría "${params.category}" (máximo ${params.maxUpdates})`,
    connectorCapability: "windows.update",
    async readState({ connector, server, credentials, params }) {
      const category = String(params.category) as WindowsUpdateCategoryKey;
      const compliance = await connector.getWindowsUpdateCompliance(server, credentials);
      const categoryId = windowsUpdateCategoryIds[category];
      const matched = compliance.pending.filter((update) => update.categoryIds.some((id) => id.toLowerCase() === categoryId));
      return {
        value: matched.length === 0 ? "installed" : "pending",
        target: `windows_update_category:${category}`,
        snapshot: { category, matched },
      };
    },
    requestedValue: () => "installed",
    validateState(state, { params }) {
      const snapshot = state.snapshot as { matched?: unknown[] } | undefined;
      const matchedCount = snapshot?.matched?.length ?? 0;
      if (state.value !== "pending" || matchedCount === 0) {
        failPrecondition("No hay actualizaciones pendientes para la categoría indicada");
      }
      const maxUpdates = Number(params.maxUpdates);
      if (matchedCount > maxUpdates) {
        failPrecondition(`Hay ${matchedCount} actualizaciones pendientes en la categoría; aumenta maxUpdates hasta ${matchedCount} (máximo 20) o instala por lotes`);
      }
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      await connector.installWindowsUpdatesByCategory(server, credentials, {
        category: String(params.category) as WindowsUpdateCategoryKey,
        maxUpdates: Number(params.maxUpdates),
      });
    },
    resultExtras(state) {
      if (state.snapshot && typeof state.snapshot === "object" && "category" in state.snapshot) {
        return { category: (state.snapshot as { category?: unknown }).category };
      }
      return {};
    },
  }),
];
