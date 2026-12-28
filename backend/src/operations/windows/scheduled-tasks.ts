import { z } from "zod";
import type { ScheduledTaskDefinition, ScheduledTaskSnapshot } from "../../interfaces/server-connector.js";
import { failPrecondition, defineOperation, type OperationContext } from "../controlled-operation.js";
import { isReservedWindowsTask } from "./reserved-tasks.js";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const taskNameSchema = z.string().trim().min(1, "Indica el nombre de la tarea programada.").max(200)
  .refine(noWildcards, "El nombre de la tarea no puede contener comodines ni caracteres de control.");
const taskPathSchema = z.string().trim().min(1).max(260)
  .refine((value) => value.startsWith("\\") && value.endsWith("\\") && !value.includes("..") && !/[\u0000-\u001f\u007f*?]/.test(value), "La ruta de la tarea debe ser absoluta y terminar en \\.");

const reservedTaskRefinement = (input: { taskPath: string; taskName: string }, context: { addIssue: (issue: { code: "custom"; path: string[]; message: string }) => void }) => {
  if (isReservedWindowsTask(input.taskPath, input.taskName)) {
    context.addIssue({ code: "custom", path: ["taskName"], message: "La tarea programada está reservada para operaciones de energía" });
  }
};

const scheduledTaskSchema = z.object({
  taskName: taskNameSchema,
  taskPath: taskPathSchema,
  enabled: z.boolean(),
}).strict().superRefine(reservedTaskRefinement);
const scheduledTaskRunSchema = z.object({
  taskName: taskNameSchema,
  taskPath: taskPathSchema,
}).strict().superRefine(reservedTaskRefinement);
const scheduledTaskRefSchema = scheduledTaskRunSchema;

const protectedWindowsPrograms = new Set([
  "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
  "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe", "wmic.exe", "schtasks.exe",
]);
export function isProtectedWindowsProgram(program: string): boolean {
  const basename = program.split("\\").pop()?.trim().toLowerCase() ?? "";
  return protectedWindowsPrograms.has(basename);
}
const scheduledTaskProgramSchema = z.string().trim().min(4, "Indica la ruta absoluta del ejecutable .exe.").max(260, "La ruta del ejecutable no puede superar 260 caracteres.")
  .regex(/^[A-Za-z]:\\(?:[A-Za-z0-9_.@#$&+()\- ]+\\)*[A-Za-z0-9_.@#$&+()\- ]+\.exe$/, "Usa una ruta absoluta .exe válida sin comodines, comillas ni variables.")
  .refine((value) => !value.split("\\").some((part) => part === "." || part === ".." || part.trim() !== part), "La ruta no puede contener segmentos relativos ni espacios al borde.")
  .refine((value) => !isProtectedWindowsProgram(value), "No se permite ejecutar shells o utilidades de scripting no aprobadas.");
const scheduledTaskDefinitionSchema = z.object({
  taskName: taskNameSchema,
  taskPath: taskPathSchema,
  program: scheduledTaskProgramSchema,
  arguments: z.string().trim().max(500, "Los argumentos no pueden superar 500 caracteres.").regex(/^[\x20-\x7E]*$/, "Los argumentos solo pueden contener caracteres imprimibles ASCII.").optional(),
  triggerType: z.enum(["startup", "daily"], { message: "El trigger debe ser startup o daily." }),
  startTime: z.string().trim().regex(/^([01]\d|2[0-3]):[0-5]\d$/, "La hora debe tener formato HH:MM (24 h).").optional(),
}).strict().superRefine((input, context) => {
  if (input.triggerType === "daily" && !input.startTime) {
    context.addIssue({ code: "custom", path: ["startTime"], message: "Indica la hora diaria en formato HH:MM." });
  }
  if (input.triggerType === "startup" && input.startTime) {
    context.addIssue({ code: "custom", path: ["startTime"], message: "La hora solo aplica al trigger daily." });
  }
}).superRefine(reservedTaskRefinement);

function taskTarget(params: Record<string, unknown>): string {
  return `scheduled_task:${String(params.taskPath)}${String(params.taskName)}`;
}

function taskRef(params: Record<string, unknown>): { taskName: string; taskPath: string } {
  return { taskName: String(params.taskName), taskPath: String(params.taskPath) };
}

function scheduledTaskDefinitionFromParams(params: Record<string, unknown>): ScheduledTaskDefinition {
  return {
    taskName: String(params.taskName),
    taskPath: String(params.taskPath),
    program: String(params.program),
    arguments: typeof params.arguments === "string" && params.arguments.trim() ? params.arguments.trim() : null,
    triggerType: params.triggerType === "daily" ? "daily" : "startup",
    startTime: typeof params.startTime === "string" && params.startTime.trim() ? params.startTime.trim() : null,
  };
}

async function readTaskSnapshot(context: OperationContext<"windows.scheduled_task">) {
  const { taskName, taskPath } = taskRef(context.params);
  const snapshot = await context.connector.getScheduledTaskSnapshot(context.server, context.credentials, taskName, taskPath);
  return { value: snapshot.exists ? "present" : "absent", target: taskTarget(context.params), snapshot };
}

export const windowsScheduledTaskOperations = [
  defineOperation({
    id: "windows.scheduled_task.set_enabled",
    version: 1,
    title: "Activar o desactivar tarea programada",
    description: "Cambia el estado habilitado de una tarea programada existente en Windows Server. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: scheduledTaskSchema,
    summarize: (params: { taskName: string; taskPath: string; enabled: boolean }) => `${params.enabled ? "Activar" : "Desactivar"} tarea "${params.taskPath}${params.taskName}"`,
    connectorCapability: "windows.scheduled_task",
    examples: [{ taskName: "LimpiezaTemporal", taskPath: "\\InfraOps\\", enabled: true }],
    async readState({ connector, server, credentials, params }) {
      const { taskName, taskPath } = taskRef(params);
      const state = await connector.getScheduledTaskState(server, credentials, taskName, taskPath);
      return { value: state.enabled, target: taskTarget(params) };
    },
    requestedValue: (params) => Boolean(params.enabled),
    async apply({ connector, server, credentials, params }, value) {
      const { taskName, taskPath } = taskRef(params);
      await connector.setScheduledTaskEnabled(server, credentials, taskName, taskPath, value === true);
    },
  }),
  defineOperation({
    id: "windows.scheduled_task.run",
    version: 1,
    idempotent: false,
    title: "Ejecutar tarea programada ahora",
    description: "Inicia inmediatamente una tarea programada existente y habilitada con Start-ScheduledTask. No es reversible: no se puede deshacer una ejecución ya iniciada. Requiere aprobación de otra persona.",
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
    schema: scheduledTaskRunSchema,
    summarize: (params: { taskName: string; taskPath: string }) => `Ejecutar ahora tarea "${params.taskPath}${params.taskName}"`,
    connectorCapability: "windows.scheduled_task",
    warnings: ["La ejecución de la tarea no se puede deshacer una vez iniciada."],
    examples: [{ taskName: "LimpiezaTemporal", taskPath: "\\InfraOps\\" }],
    async readState({ connector, server, credentials, params }) {
      const { taskName, taskPath } = taskRef(params);
      const state = await connector.getScheduledTaskRunState(server, credentials, taskName, taskPath);
      const available = state.enabled && state.state !== "Disabled";
      return { value: available ? "available" : "disabled", target: taskTarget(params) };
    },
    requestedValue: () => "available",
    validateState(state) {
      if (state.value !== "available") failPrecondition("La tarea programada no está habilitada");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      const { taskName, taskPath } = taskRef(params);
      await connector.runScheduledTask(server, credentials, taskName, taskPath);
    },
  }),
  defineOperation({
    id: "windows.scheduled_task.create",
    version: 1,
    title: "Crear tarea programada",
    description: "Crea una tarea programada en Windows ejecutada como SYSTEM con trigger startup o daily y ejecutable .exe validado (sin shells ni scripting). Requiere aprobación crítica de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: scheduledTaskDefinitionSchema,
    summarize: (params: { taskPath: string; taskName: string; program: string; triggerType: string; startTime?: string }) => `Crear tarea "${params.taskPath}${params.taskName}" (${params.triggerType}${params.startTime ? ` ${params.startTime}` : ""}) con ${params.program}`,
    connectorCapability: "windows.scheduled_task",
    examples: [{ taskName: "LimpiezaTemporal", taskPath: "\\InfraOps\\", program: "C:\\Windows\\System32\\notepad.exe", triggerType: "startup" }],
    readState: readTaskSnapshot,
    requestedValue: () => "present",
    validateState(state) {
      if (state.value !== "absent") failPrecondition("La tarea programada ya existe");
    },
    async apply({ connector, server, credentials, params }, value, options) {
      const { taskName, taskPath } = taskRef(params);
      if (options.revert) {
        if (value === "present") return;
        await connector.unregisterScheduledTask(server, credentials, taskName, taskPath);
        return;
      }
      await connector.registerScheduledTask(server, credentials, scheduledTaskDefinitionFromParams(params), false);
    },
  }),
  defineOperation({
    id: "windows.scheduled_task.update",
    version: 1,
    title: "Actualizar tarea programada",
    description: "Actualiza acción y trigger de una tarea programada existente usando SYSTEM, guardando snapshot XML para rollback. Ejecutable .exe validado sin shells ni scripting. Requiere aprobación crítica.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: scheduledTaskDefinitionSchema,
    summarize: (params: { taskPath: string; taskName: string; program: string; triggerType: string; startTime?: string }) => `Actualizar tarea "${params.taskPath}${params.taskName}" (${params.triggerType}${params.startTime ? ` ${params.startTime}` : ""}) con ${params.program}`,
    connectorCapability: "windows.scheduled_task",
    examples: [{ taskName: "LimpiezaTemporal", taskPath: "\\InfraOps\\", program: "C:\\Windows\\System32\\notepad.exe", triggerType: "startup" }],
    readState: readTaskSnapshot,
    requestedValue: () => "present",
    validateState(state) {
      if (state.value !== "present") failPrecondition("La tarea programada no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const { taskName, taskPath } = taskRef(params);
      if (options.revert) {
        const snapshot = options.snapshot as ScheduledTaskSnapshot | undefined;
        if (!snapshot?.xml) throw new Error("No hay snapshot XML para revertir la tarea programada");
        await connector.restoreScheduledTask(server, credentials, taskName, taskPath, snapshot.xml);
        return;
      }
      await connector.registerScheduledTask(server, credentials, scheduledTaskDefinitionFromParams(params), true);
    },
  }),
  defineOperation({
    id: "windows.scheduled_task.delete",
    version: 1,
    title: "Eliminar tarea programada",
    description: "Elimina una tarea programada existente guardando snapshot XML y restaurándola si falla la eliminación/verificación. Requiere aprobación crítica de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 30_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: scheduledTaskRefSchema,
    summarize: (params: { taskPath: string; taskName: string }) => `Eliminar tarea "${params.taskPath}${params.taskName}"`,
    connectorCapability: "windows.scheduled_task",
    warnings: ["La eliminación definitiva de la tarea no es reversible si no hay snapshot válido."],
    examples: [{ taskName: "LimpiezaTemporal", taskPath: "\\InfraOps\\" }],
    readState: readTaskSnapshot,
    requestedValue: () => "absent",
    validateState(state) {
      if (state.value !== "present") failPrecondition("La tarea programada no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const { taskName, taskPath } = taskRef(params);
      if (options.revert) {
        const snapshot = options.snapshot as ScheduledTaskSnapshot | undefined;
        if (!snapshot?.xml) throw new Error("No hay snapshot XML para revertir la tarea programada");
        await connector.restoreScheduledTask(server, credentials, taskName, taskPath, snapshot.xml);
        return;
      }
      await connector.unregisterScheduledTask(server, credentials, taskName, taskPath);
    },
  }),
];
