import { z } from "zod";
import type { IisBindingState } from "../../interfaces/server-connector.js";
import { defineOperation, failPrecondition } from "../controlled-operation.js";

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
const windowsIisAppPoolStartModeSchema = z.object({
  appPoolName: windowsIisResourceNameSchema,
  startMode: z.enum(["ondemand", "alwaysrunning"], { message: "El modo de inicio debe ser ondemand o alwaysrunning." }),
}).strict();
const windowsIisHostHeaderSchema = z.string().trim().max(253, "El host del binding no puede superar 253 caracteres.")
  .refine((value) => value === "" || (/^(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(value) && !value.includes("..")), "El host del binding no es válido.");
const windowsIisBindingBaseSchema = z.object({
  siteName: windowsIisResourceNameSchema,
  protocol: z.enum(["http", "https"], { message: "El protocolo debe ser http o https." }),
  port: z.number().int("El puerto debe ser un entero.").min(1, "El puerto debe estar entre 1 y 65535.").max(65535, "El puerto debe estar entre 1 y 65535."),
  hostHeader: windowsIisHostHeaderSchema.optional(),
}).strict();
const windowsIisBindingAddSchema = windowsIisBindingBaseSchema.extend({
  certificateThumbprint: z.string().trim().max(64, "La huella del certificado no es válida.")
    .refine((value) => /^[0-9A-Fa-f]{40}$/.test(value.replace(/[\s:]/g, "")), "La huella del certificado debe ser SHA-1 de 40 hexadecimales.")
    .meta({ description: "Obligatorio para protocolo https y prohibido para http." })
    .optional(),
}).strict().superRefine((input, context) => {
  if (input.protocol === "https" && !input.certificateThumbprint) {
    context.addIssue({ code: "custom", path: ["certificateThumbprint"], message: "El binding HTTPS requiere certificateThumbprint." });
  }
  if (input.protocol === "http" && input.certificateThumbprint) {
    context.addIssue({ code: "custom", path: ["certificateThumbprint"], message: "El binding HTTP no usa certificado." });
  }
});

function normalizeIisBindingParams(params: Record<string, unknown>): Record<string, unknown> {
  return {
    ...params,
    ...(typeof params.hostHeader === "string"
      ? { hostHeader: params.hostHeader.trim().toLowerCase() }
      : {}),
    ...(typeof params.certificateThumbprint === "string"
      ? { certificateThumbprint: params.certificateThumbprint.replace(/[\s:]/g, "").toUpperCase() }
      : {}),
  };
}

function iisBindingTarget(params: Record<string, unknown>): string {
  const host = typeof params.hostHeader === "string" && params.hostHeader.trim() !== "" ? params.hostHeader.trim().toLowerCase() : "";
  return `iis_binding:${String(params.siteName)}:${String(params.protocol)}:${Number(params.port)}:${host}`;
}

function iisBindingInput(params: Record<string, unknown>): {
  siteName: string;
  protocol: "http" | "https";
  port: number;
  hostHeader: string | null;
} {
  return {
    siteName: String(params.siteName),
    protocol: String(params.protocol) as "http" | "https",
    port: Number(params.port),
    hostHeader: typeof params.hostHeader === "string" && params.hostHeader.trim() !== "" ? params.hostHeader.trim().toLowerCase() : null,
  };
}

export const windowsIisOperations = [
  defineOperation({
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
    connectorCapability: "windows.iis",
    async readState({ connector, server, credentials, params }) {
      const siteName = String(params.siteName);
      const state = await connector.getIisSiteState(server, credentials, siteName);
      if (!["started", "stopped"].includes(state.state)) {
        throw new Error(`El sitio IIS ${siteName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      return { value: state.state, target: `iis_site:${siteName}` };
    },
    requestedValue: (params) => String(params.state),
    async apply({ connector, server, credentials, params }, value) {
      const state = String(value);
      if (state !== "started" && state !== "stopped") throw new Error("Estado de sitio IIS no válido");
      await connector.setIisSiteState(server, credentials, String(params.siteName), state);
    },
  }),
  defineOperation({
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
    connectorCapability: "windows.iis",
    async readState({ connector, server, credentials, params }) {
      const appPoolName = String(params.appPoolName);
      const state = await connector.getIisAppPoolState(server, credentials, appPoolName);
      if (!["started", "stopped"].includes(state.state)) {
        throw new Error(`El pool IIS ${appPoolName} está en estado ${state.state} y no se puede operar de forma reversible`);
      }
      return { value: state.state, target: `iis_app_pool:${appPoolName}` };
    },
    requestedValue: (params) => String(params.state),
    async apply({ connector, server, credentials, params }, value) {
      const state = String(value);
      if (state !== "started" && state !== "stopped") throw new Error("Estado de pool IIS no válido");
      await connector.setIisAppPoolState(server, credentials, String(params.appPoolName), state);
    },
  }),
  defineOperation({
    id: "windows.iis.app_pool.recycle",
    version: 1,
    idempotent: false,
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
    connectorCapability: "windows.iis",
    async readState({ connector, server, credentials, params }) {
      const appPoolName = String(params.appPoolName);
      const state = await connector.getIisAppPoolState(server, credentials, appPoolName);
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
      await connector.recycleIisAppPool(server, credentials, String(params.appPoolName));
    },
  }),
  defineOperation({
    id: "windows.iis.app_pool.set_start_mode",
    version: 1,
    title: "Cambiar modo de inicio de pool IIS",
    description: "Cambia el modo de inicio (OnDemand/AlwaysRunning) de un pool de aplicaciones IIS existente con snapshot y rollback. Requiere aprobación de otra persona.",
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
    schema: windowsIisAppPoolStartModeSchema,
    summarize: (params: { appPoolName: string; startMode: string }) => `Cambiar pool IIS "${params.appPoolName}" a modo de inicio ${params.startMode}`,
    connectorCapability: "windows.iis",
    async readState({ connector, server, credentials, params }) {
      const appPoolName = String(params.appPoolName);
      const state = await connector.getIisAppPoolStartMode(server, credentials, appPoolName);
      return { value: state.startMode, target: `iis_app_pool:${appPoolName}`, snapshot: state };
    },
    requestedValue: (params) => String(params.startMode),
    async apply({ connector, server, credentials, params }, value) {
      const startMode = String(value);
      if (startMode !== "ondemand" && startMode !== "alwaysrunning") throw new Error("Modo de inicio de pool IIS no válido");
      await connector.setIisAppPoolStartMode(server, credentials, String(params.appPoolName), startMode);
    },
  }),
  defineOperation({
    id: "windows.iis.binding.add",
    version: 1,
    title: "Agregar binding a sitio IIS",
    description: "Agrega un binding HTTP o HTTPS a un sitio IIS existente con protocolo, puerto, host opcional y certificado obligatorio para HTTPS. Bloquea puertos críticos de administración y elimina el binding si falla la verificación. Requiere aprobación de otra persona.",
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
    schema: windowsIisBindingAddSchema,
    examples: [{ siteName: "Default Web Site", protocol: "http", port: 8080, hostHeader: "ejemplo.local" }],
    summarize: (params: { siteName: string; protocol: string; port: number; hostHeader?: string }) => `Agregar binding ${params.protocol} al sitio IIS "${params.siteName}" en puerto ${params.port}${params.hostHeader ? ` (${params.hostHeader})` : ""}`,
    connectorCapability: "windows.iis",
    normalizeParams: normalizeIisBindingParams,
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getIisBindingState(server, credentials, iisBindingInput(params));
      return { value: state.exists ? "present" : "absent", target: iisBindingTarget(params), snapshot: state };
    },
    requestedValue: () => "present",
    validateState(state, { params, server }) {
      if (state.value !== "absent") failPrecondition("Ya existe un binding IIS con ese protocolo, puerto y host");
      const port = Number(params.port);
      const criticalPorts = new Set([server.port, 3389, 5985, 5986]);
      if (criticalPorts.has(port)) failPrecondition("No se puede crear un binding IIS en un puerto crítico de administración");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const input = iisBindingInput(params);
      if (options.revert) {
        await connector.removeIisBinding(server, credentials, input);
        return;
      }
      await connector.addIisBinding(server, credentials, {
        ...input,
        certificateThumbprint: typeof params.certificateThumbprint === "string" && params.certificateThumbprint !== ""
          ? params.certificateThumbprint
          : null,
      });
    },
  }),
  defineOperation({
    id: "windows.iis.binding.remove",
    version: 1,
    title: "Quitar binding de sitio IIS",
    description: "Quita un binding HTTP o HTTPS de un sitio IIS existente guardando snapshot para recrearlo con su certificado si falla la verificación. Requiere aprobación de otra persona.",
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
    schema: windowsIisBindingBaseSchema,
    summarize: (params: { siteName: string; protocol: string; port: number; hostHeader?: string }) => `Quitar binding ${params.protocol} del sitio IIS "${params.siteName}" en puerto ${params.port}${params.hostHeader ? ` (${params.hostHeader})` : ""}`,
    connectorCapability: "windows.iis",
    normalizeParams: normalizeIisBindingParams,
    async readState({ connector, server, credentials, params }) {
      const state = await connector.getIisBindingState(server, credentials, iisBindingInput(params));
      return { value: state.exists ? "present" : "absent", target: iisBindingTarget(params), snapshot: state };
    },
    requestedValue: () => "absent",
    validateState(state) {
      if (state.value !== "present") failPrecondition("El binding IIS no existe");
    },
    async apply({ connector, server, credentials, params }, _value, options) {
      const input = iisBindingInput(params);
      if (options.revert) {
        const snapshot = options.snapshot as IisBindingState | undefined;
        await connector.addIisBinding(server, credentials, {
          ...input,
          certificateThumbprint: snapshot?.certificateThumbprint ?? null,
        });
        return;
      }
      await connector.removeIisBinding(server, credentials, input);
    },
  }),
];
