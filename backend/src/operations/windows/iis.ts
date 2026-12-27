import { z } from "zod";
import { failPrecondition, type ControlledOperation } from "../controlled-operation.js";

const noWildcards = (value: string) => !/[\u0000-\u001f\u007f*?]/.test(value);
const windowsIisResourceNameSchema = z.string().trim().min(1, "Indica el nombre del recurso IIS.").max(200)
  .regex(/^[A-Za-z0-9_.() -]{1,200}$/, "El nombre del recurso IIS contiene caracteres no permitidos.")
  .refine(noWildcards, "El nombre del recurso IIS no puede contener comodines ni caracteres de control.");
const windowsIisSiteSchema = z.object({
  siteName: windowsIisResourceNameSchema,
  state: z.enum(["started", "stopped"], { message: "El estado debe ser started o stopped." }),
}).strict();
const windowsIisAppPoolSchema = z.object({
  appPoolName: windowsIisResourceNameSchema,
  state: z.enum(["started", "stopped"], { message: "El estado debe ser started o stopped." }),
}).strict();
const windowsIisAppPoolRecycleSchema = z.object({
  appPoolName: windowsIisResourceNameSchema,
}).strict();

export const windowsIisOperations = [
  {
    id: "windows.iis.site.set_state",
    version: 1,
    title: "Iniciar o detener sitio IIS",
    description: "Inicia o detiene un sitio de IIS existente usando WebAdministration, con verificación y rollback al estado anterior. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: windowsIisSiteSchema,
    summarize: (params: { siteName: string; state: string }) => `${params.state === "started" ? "Iniciar" : "Detener"} sitio IIS "${params.siteName}"`,
    connectorMethods: ["getIisSiteState", "setIisSiteState"],
    async readState({ connector, server, credentials, params }) {
      const siteName = String(params.siteName);
      const state = await connector.getIisSiteState!(server, credentials, siteName);
      if (!["started", "stopped"].includes(state.state)) {
        throw new Error(`El sitio IIS ${siteName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      return { value: state.state, target: `iis_site:${siteName}` };
    },
    requestedValue: (params) => String(params.state),
    async apply({ connector, server, credentials, params }, value) {
      const state = String(value);
      if (state !== "started" && state !== "stopped") throw new Error("Estado de sitio IIS no válido");
      await connector.setIisSiteState!(server, credentials, String(params.siteName), state);
    },
  },
  {
    id: "windows.iis.app_pool.set_state",
    version: 1,
    title: "Iniciar o detener pool de aplicaciones IIS",
    description: "Inicia o detiene un pool de aplicaciones IIS existente usando WebAdministration, con verificación y rollback al estado anterior. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_reversible",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 2,
    supportsRollback: true,
    schema: windowsIisAppPoolSchema,
    summarize: (params: { appPoolName: string; state: string }) => `${params.state === "started" ? "Iniciar" : "Detener"} pool IIS "${params.appPoolName}"`,
    connectorMethods: ["getIisAppPoolState", "setIisAppPoolState"],
    async readState({ connector, server, credentials, params }) {
      const appPoolName = String(params.appPoolName);
      const state = await connector.getIisAppPoolState!(server, credentials, appPoolName);
      if (!["started", "stopped"].includes(state.state)) {
        throw new Error(`El pool IIS ${appPoolName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      return { value: state.state, target: `iis_app_pool:${appPoolName}` };
    },
    requestedValue: (params) => String(params.state),
    async apply({ connector, server, credentials, params }, value) {
      const state = String(value);
      if (state !== "started" && state !== "stopped") throw new Error("Estado de pool IIS no válido");
      await connector.setIisAppPoolState!(server, credentials, String(params.appPoolName), state);
    },
  },
  {
    id: "windows.iis.app_pool.recycle",
    version: 1,
    title: "Reciclar pool de aplicaciones IIS",
    description: "Recicla un pool de aplicaciones IIS actualmente iniciado con Restart-WebAppPool. No es reversible: los procesos de trabajo del pool se reinician. Requiere aprobación de otra persona.",
    os: "windows",
    connector: "winrm",
    permission: "actions:request",
    approvalPermission: "actions:approve",
    risk: "change_critical",
    requiresApproval: true,
    supportsDryRun: true,
    timeoutMs: 45_000,
    maxAttempts: 1,
    supportsRollback: false,
    schema: windowsIisAppPoolRecycleSchema,
    summarize: (params: { appPoolName: string }) => `Reciclar pool IIS "${params.appPoolName}"`,
    connectorMethods: ["getIisAppPoolState", "recycleIisAppPool"],
    async readState({ connector, server, credentials, params }) {
      const appPoolName = String(params.appPoolName);
      const state = await connector.getIisAppPoolState!(server, credentials, appPoolName);
      if (!["started", "stopped"].includes(state.state)) {
        throw new Error(`El pool IIS ${appPoolName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      return { value: state.state, target: `iis_app_pool:${appPoolName}` };
    },
    requestedValue: () => "started",
    validateState(state) {
      if (state.value !== "started") failPrecondition("El pool IIS debe estar iniciado para reciclarse");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      if (options.revert) return;
      await connector.recycleIisAppPool!(server, credentials, String(params.appPoolName));
    },
  },
] as const satisfies readonly ControlledOperation[];
