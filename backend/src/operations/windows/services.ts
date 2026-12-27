import { z } from "zod";
import { type ControlledOperation } from "../controlled-operation.js";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const protectedWindowsServices = new Set([
  "lsass", "csrss", "smss", "wininit", "winlogon", "services", "dcomlaunch", "rpcss", "samss", "lsm", "winmgmt", "eventlog", "schedule", "system",
]);
export function isProtectedWindowsService(name: string): boolean {
  return protectedWindowsServices.has(name.trim().toLowerCase());
}

const windowsServiceNameSchema = z.string().trim().min(1, "Indica el nombre del servicio de Windows.").max(200)
  .regex(/^[A-Za-z0-9_.@$() -]+$/, "El nombre del servicio contiene caracteres no permitidos.")
  .refine(noWildcards, "El nombre del servicio no puede contener comodines ni caracteres de control.")
  .refine((value) => !isProtectedWindowsService(value), "No se puede operar sobre un servicio crítico del sistema.");

const windowsServiceControlSchema = z.object({
  serviceName: windowsServiceNameSchema,
  action: z.enum(["start", "stop", "restart"], { message: "La acción debe ser start, stop o restart." }),
}).strict();

const windowsServiceStartModeSchema = z.object({
  serviceName: windowsServiceNameSchema,
  startupType: z.enum(["automatic", "manual", "disabled"], { message: "El tipo de inicio debe ser automatic, manual o disabled." }),
}).strict();

export const windowsServiceOperations = [
  {
    id: "windows.service.control",
    version: 1,
    title: "Iniciar, detener o reiniciar servicio de Windows",
    description: "Ejecuta Start-Service/Stop-Service/Restart-Service sobre un servicio existente, verifica el estado posterior y revierte si falla. Bloquea servicios críticos del sistema. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    supportsRollback: true,
    schema: windowsServiceControlSchema,
    summarize: (params: { serviceName: string; action: string }) => `Ejecutar ${params.action} sobre servicio "${params.serviceName}"`,
    connectorMethods: ["getWindowsServiceState", "setWindowsServiceState"],
    async readState({ connector, server, credentials, params }) {
      const serviceName = String(params.serviceName);
      const state = await connector.getWindowsServiceState!(server, credentials, serviceName);
      if (!["running", "stopped"].includes(state.status)) {
        throw new Error(`El servicio ${serviceName} está en estado ${state.status} y no se puede operar de forma reversible`);
      }
      if (params.action === "restart" && state.status !== "running") {
        throw new Error(`No se puede reiniciar el servicio ${serviceName} porque no está en ejecución`);
      }
      return { value: state.status, target: `service:${serviceName}` };
    },
    requestedValue: (params) => (String(params.action) === "stop" ? "stopped" : "running"),
    async apply({ connector, server, credentials, params }, value, options) {
      const action = options.revert ? (value === "running" ? "start" : "stop") : String(params.action);
      if (action !== "start" && action !== "stop" && action !== "restart") throw new Error("Acción de servicio no válida");
      await connector.setWindowsServiceState!(server, credentials, String(params.serviceName), action);
    },
  },
  {
    id: "windows.service.set_start_mode",
    version: 1,
    title: "Cambiar modo de inicio de servicio de Windows",
    description: "Cambia el tipo de inicio de un servicio existente (automático, manual o deshabilitado) mediante Set-Service, con verificación y rollback. Requiere aprobación de otra persona.",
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
    schema: windowsServiceStartModeSchema,
    summarize: (params: { serviceName: string; startupType: string }) => `Cambiar inicio de servicio "${params.serviceName}" a ${params.startupType}`,
    connectorMethods: ["getWindowsServiceState", "setWindowsServiceStartupType"],
    async readState({ connector, server, credentials, params }) {
      const serviceName = String(params.serviceName);
      const state = await connector.getWindowsServiceState!(server, credentials, serviceName);
      if (!["automatic", "manual", "disabled"].includes(state.startMode)) {
        throw new Error(`El servicio ${serviceName} tiene un modo de inicio no reversible`);
      }
      return { value: state.startMode, target: `service:${serviceName}` };
    },
    requestedValue: (params) => String(params.startupType),
    async apply({ connector, server, credentials, params }, value) {
      const startupType = String(value);
      if (startupType !== "automatic" && startupType !== "manual" && startupType !== "disabled") {
        throw new Error("Tipo de inicio del servicio no válido");
      }
      await connector.setWindowsServiceStartupType!(server, credentials, String(params.serviceName), startupType);
    },
  },
] as const satisfies readonly ControlledOperation[];
